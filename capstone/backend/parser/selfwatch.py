"""SIEM 자체 이벤트(siren_*) — DB 감시 (Q16 a, 보안 재확인 N1).

syslog 로 들어온 'siren' 줄은 누구나(127.0.0.1:5514 직접 송신 포함) 만들 수 있으므로 siren_* 이벤트로 쓰지 않는다.
대신 웹이 같은 트랜잭션으로 남기는 login_history · admin_audit_log 의 새 행을 커서(parse_cursor) 이후부터 읽어
정규화 이벤트를 만든다. 시각은 DB 행의 created_at (서버 시각).

매핑 (services.selflog 와 같은 의미):
  login_history  SUCCESS → siren_login_success (role) · FAIL/LOCKED → siren_login_failed (reason, LOCKED 는 'LOCKED')
                 LOGOUT → siren_logout (reason) · EXPIRED → 만들지 않음
                 LOCKED 가 그 아이디의 직전 행이 LOCKED 가 아닐 때(잠금 후 첫 시도) → siren_account_locked 도 추가
                   실제 계정 잠금 · 가짜 잠금(없는 ID · 비활성)이 똑같이 login_history 에 LOCKED 로 남으므로
                   두 경우가 같은 형태가 된다. 한계: 잠금된 뒤 시도가 한 번도 없으면 잠금 이벤트는 생기지 않는다.
  admin_audit_log action=LOCK 을 뺀 나머지 → siren_admin_action (action · menu · target · summary · role)
                 (LOCK 은 실제 계정에만 있어 가짜 잠금과 구분되므로 쓰지 않는다 — 웹 selflog 와 같은 규칙)

저장: normalized_event 의 NOT NULL raw 참조를 위해 raw_log 에 원문 대용 행([출처#ID] event=... 한 줄,
parse_status SUCCESS)과 parse_result(SUCCESS, 규칙 없음) 를 함께 넣는다. 수집 대상은 parse.self_target_name 이름의
내부 대상(FILE_UPLOAD 방식 · 127.0.0.1)이며, 없으면 만든다 (설치본마다 ID 가 달라도 이름으로 찾는다).
커서: parse_cursor(name, last_id). 처음 시작할 때는 현재 최대 ID 에서 시작한다 (이미 syslog 경로로 만든 siren_*
이벤트와 중복되지 않게, 소급하지 않음). 커서 읽기(FOR UPDATE) · 이벤트 쓰기 · 커서 갱신은 한 트랜잭션.
커밋 순서가 ID 순서와 다를 수 있어 created_at 이 parse.self_watch_lag_sec 초 지난 행만 읽는다.
"""
import hashlib
import logging

from database.db import connect, jsonb
from services.common import config_value, iso
from services.selflog import format_message

log = logging.getLogger('parser.selfwatch')

LOG_TYPE = 'AUTH'

SOURCES = {
    'login_history': """
        SELECT h.history_id AS id, h.created_at, h.input_login_id AS login_id, host(h.client_ip) AS ip,
               h.result, h.fail_reason, u.role,
               h.result = 'LOCKED' AND COALESCE((SELECT p.result FROM login_history p
                                                  WHERE p.input_login_id = h.input_login_id AND p.history_id < h.history_id
                                                  ORDER BY p.history_id DESC LIMIT 1), '') <> 'LOCKED' AS lock_start
          FROM login_history h LEFT JOIN admin_user u ON u.user_id = h.user_id
         WHERE h.history_id > %(last)s AND h.created_at <= now() - make_interval(secs => %(lag)s)
         ORDER BY h.history_id LIMIT %(n)s
    """,
    'admin_audit_log': """
        SELECT a.audit_id AS id, a.created_at, u.login_id, u.role, host(a.client_ip) AS ip,
               a.action, a.menu, a.target_table, a.target_id, a.summary
          FROM admin_audit_log a LEFT JOIN admin_user u ON u.user_id = a.user_id
         WHERE a.audit_id > %(last)s AND a.created_at <= now() - make_interval(secs => %(lag)s)
         ORDER BY a.audit_id LIMIT %(n)s
    """,
}
MAX_ID = {'login_history': 'SELECT COALESCE(max(history_id), 0) AS m FROM login_history',
          'admin_audit_log': 'SELECT COALESCE(max(audit_id), 0) AS m FROM admin_audit_log'}


def events_for(source, row):
    """DB 행 1개 → [(event, {key: value})] (services.selflog 형식의 필드)."""
    base = {'user': row['login_id'], 'src_ip': row['ip']}
    if source == 'login_history':
        result = row['result']
        if result == 'SUCCESS':
            return [('login_success', base | {'role': row['role']})]
        if result == 'FAIL':
            return [('login_failed', base | {'reason': row['fail_reason']})]
        if result == 'LOCKED':
            out = [('login_failed', base | {'reason': 'LOCKED'})]
            if row['lock_start']:
                out.append(('account_locked', base))
            return out
        if result == 'LOGOUT':
            return [('logout', base | {'reason': row['fail_reason']})]
        return []  # EXPIRED
    if row['action'] == 'LOCK':
        return []
    target = row['target_table'] if row['target_id'] is None else f"{row['target_table']}:{row['target_id']}"
    # 영역 8 Q6: 보관 기간 단축 예약은 따로 이벤트 유형(위협 · 경보 규칙 대상)으로
    event = 'retention_reduce' if row['action'] == 'RETENTION_REDUCE' else 'admin_action'
    return [(event, base | {'role': row['role'], 'action': row['action'], 'menu': row['menu'],
                            'target': target, 'summary': row['summary']})]


class SelfWatch:

    def __init__(self, config, setting):
        self.config, self.setting = config, setting

    def run(self):
        """두 출처를 한 번씩. 만든 이벤트 수."""
        made = 0
        for source in SOURCES:
            with connect(self.config) as conn:  # 커서 · 이벤트 · 커서 갱신이 한 트랜잭션
                made += self._run_source(conn, source)
        return made

    def _target(self, conn):
        name = self.setting(conn, 'parse.self_target_name')
        row = conn.execute('SELECT target_id FROM collect_target WHERE name = %s AND deleted_at IS NULL', (name,)).fetchone()
        if row:
            return row['target_id']
        log.info("자체 기록용 수집 대상 '%s' 를 만듭니다", name)
        return conn.execute(
            """
            INSERT INTO collect_target (name, ip_address, description, log_type_code, collect_method, is_active)
            VALUES (%s, '127.0.0.1', 'SIEM 자체 기록(로그인 · 관리자 작업) 정규화용 내부 대상. 삭제 · 이름 변경 금지',
                    %s, 'FILE_UPLOAD', TRUE)
            RETURNING target_id
            """, (name, LOG_TYPE)).fetchone()['target_id']

    def _run_source(self, conn, source):
        cur = conn.execute('SELECT last_id FROM parse_cursor WHERE name = %s FOR UPDATE', (source,)).fetchone()
        if cur is None:  # 처음: 현재 최대 ID 부터 (소급하지 않음)
            start = conn.execute(MAX_ID[source]).fetchone()['m']
            conn.execute('INSERT INTO parse_cursor (name, last_id) VALUES (%s, %s) ON CONFLICT (name) DO NOTHING',
                         (source, start))
            log.info('%s 감시 시작: ID %s 이후', source, start)
            return 0
        rows = conn.execute(SOURCES[source], {'last': cur['last_id'], 'n': config_value('PARSE_BATCH_SIZE'),
                                              'lag': float(self.setting(conn, 'parse.self_watch_lag_sec'))}).fetchall()
        if not rows:
            return 0
        target_id = self._target(conn)
        made = 0
        for row in rows:
            for event, fields in events_for(source, row):
                self._insert(conn, source, row, target_id, event, fields)
                made += 1
        conn.execute('UPDATE parse_cursor SET last_id = %s, updated_at = now() WHERE name = %s', (rows[-1]['id'], source))
        return made

    @staticmethod
    def _insert(conn, source, row, target_id, event, fields):
        raw = f'[{source}#{row["id"]}] ' + format_message(event, **fields)
        at = row['created_at']
        rid = conn.execute(
            """
            INSERT INTO raw_log (received_at, target_id, log_type_code, raw_message, dedup_hash, parse_status)
            VALUES (%s, %s, %s, %s, %s, 'SUCCESS') RETURNING raw_log_id
            """, (at, target_id, LOG_TYPE, raw, hashlib.sha256(raw.encode('utf-8')).hexdigest())).fetchone()['raw_log_id']
        extra = {k: v for k, v in fields.items() if k not in ('user', 'src_ip') and v is not None}
        extra |= {'event': event, 'source': source, 'source_id': row['id']}
        event_type = f'siren_{event}'
        conn.execute(
            """
            INSERT INTO normalized_event (event_time, raw_log_id, raw_received_at, target_id, log_type_code,
                                          event_type_code, source_ip, user_account, extra, normalized_json)
            VALUES (%s, %s, %s, %s, %s, %s, %s::inet, %s, %s, %s)
            """, (at, rid, at, target_id, LOG_TYPE, event_type, fields['src_ip'], fields['user'], jsonb(extra),
                  jsonb({'event_time': iso(at), 'event_type': event_type, 'log_type': LOG_TYPE, 'rule': None,
                         'source_ip': fields['src_ip'], 'dest_ip': None, 'dest_port': None,
                         'user_account': fields['user'], 'host_name': None, 'extra': extra,
                         'raw': {'raw_log_id': rid, 'received_at': iso(at), 'target_id': target_id, 'sender_ip': None}})))
        conn.execute(
            """
            INSERT INTO parse_result (raw_log_id, raw_received_at, parse_rule_id, status, fail_reason, attempt_no)
            VALUES (%s, %s, NULL, 'SUCCESS', NULL, 1)
            """, (rid, at))

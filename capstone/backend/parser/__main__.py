"""파서 실행:  cd capstone/backend && .venv/bin/python -m parser

raw_log(PENDING) 를 received_at 순으로 PARSE_BATCH_SIZE 건씩 FOR UPDATE SKIP LOCKED 로 가져와
parse_rule 을 적용 → normalized_event · parse_result INSERT, raw_log.parse_status 를 SUCCESS/FAIL 로 (한 트랜잭션).
행마다 SAVEPOINT 로 격리해 한 건의 예외가 배치 전체를 실패시키지 않는다.
재파싱: 웹이 FAIL → PENDING 으로 되돌리면 다음 회차(attempt_no + 1)로 다시 처리. 이전 parse_result 는 남는다.
무한 재처리 방지: Parser 클래스 설명 참고 (의심 행만 1건씩 '처리 중단' 표시를 남기고 처리).
"""
import json
import logging
import os
import signal
import sys
import threading
import time
from zoneinfo import ZoneInfo

from config import Config
from database.db import connect, jsonb
from services import settings
from services.common import config_value, iso, truncate

from . import engine
from .selfwatch import SelfWatch

log = logging.getLogger('parser')

SERVICE_CODE = 'PARSER'
SERVICE_NAME = '파서'
VERSION = '0.1.0'
GENERIC = 'syslog_generic'

PICK_SQL = """
    SELECT r.raw_log_id, r.received_at, r.target_id, host(r.sender_ip) AS sender_ip, r.raw_message,
           j.collect_method = 'FILE_UPLOAD' IS TRUE AS from_upload   -- 업로드 로그는 원문 시각을 신뢰 (과거 로그 분석)
      FROM raw_log r
      LEFT JOIN collect_job j ON j.job_id = r.job_id
     WHERE r.parse_status = 'PENDING'
     ORDER BY r.received_at
     LIMIT %s
       FOR UPDATE OF r SKIP LOCKED
"""
INSERT_EVENT_SQL = """
    INSERT INTO normalized_event (event_time, raw_log_id, raw_received_at, target_id, log_type_code, event_type_code,
                                  source_ip, dest_ip, dest_port, user_account, host_name, extra, normalized_json)
    VALUES (%s, %s, %s, %s, %s, %s, %s::inet, %s::inet, %s, %s, %s, %s, %s)
"""
INSERT_RESULT_SQL = """
    INSERT INTO parse_result (raw_log_id, raw_received_at, parse_rule_id, status, fail_reason, attempt_no)
    VALUES (%s, %s, %s, %s, %s, %s)
"""
INFLIGHT = 'PARSER_ERROR: 처리 중단 (파서가 처리 도중 종료됨)'
REPEATED = 'PARSER_ERROR: 반복 처리 실패'
MARK_SQL = """
    INSERT INTO parse_result (raw_log_id, raw_received_at, status, fail_reason, attempt_no)
    VALUES (%s, %s, 'FAIL', %s, %s) RETURNING parse_result_id, created_at
"""
PICK_ONE_SQL = PICK_SQL.replace("WHERE r.parse_status = 'PENDING'",
                                "WHERE r.parse_status = 'PENDING' AND r.raw_log_id = %s AND r.received_at = %s"
                                ).replace('LIMIT %s', '')
FINISH_SQL = """
    UPDATE parse_result SET parse_rule_id = %s, status = %s, fail_reason = %s
     WHERE parse_result_id = %s AND created_at = %s
"""
SET_STATUS_SQL = 'UPDATE raw_log SET parse_status = %s WHERE raw_log_id = %s AND received_at = %s'


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.processed = self.success = self.fail = self.generic = self.errors = 0

    def add(self, **kw):
        with self.lock:
            for k, v in kw.items():
                setattr(self, k, getattr(self, k) + v)

    def snapshot(self):
        """heartbeat message dict. errors_recent 는 직전 snapshot 이후 건수 (호출 시 0 으로)."""
        with self.lock:
            errors, self.errors = self.errors, 0
            return {'processed_total': self.processed, 'success_total': self.success, 'fail_total': self.fail,
                    'generic_total': self.generic, 'errors_recent': errors}, errors


def setting(conn, key):
    return settings.get(conn, key)


class Parser:
    """배치 처리 + 의심 행 1건 처리.

    정상 배치: 처음 시도하는 행은 표시 없이 한 트랜잭션(행마다 SAVEPOINT)으로 처리한다 (쓰기 비용 최소).
    의심 행: 기동 직후 첫 배치 · 배치가 예외로 실패한 다음 배치의 행 전부, 그리고 '처리 중단' 표시가 남은 행.
      1건씩 별도 트랜잭션으로, 처리 전에 회차 행(FAIL '처리 중단')을 별도 커밋으로 남긴 뒤 결과로 고친다.
      프로세스가 죽으면 그 행에만 표시가 남아 다음에 다시 의심 행이 된다. 마지막 정상 종료 회차 이후의 표시가
      PARSE_MAX_INFLIGHT_RETRY 를 넘으면 처리하지 않고 FAIL('반복 처리 실패') — 범인 1건만 걸러진다.
    """

    def __init__(self, config, stats):
        self.config, self.stats = config, stats
        self.rules, self.event_types = [], {}
        self.loaded_at = None
        self.rule_errors = None
        self.suspect_mode = True  # 기동 직후: 이전 프로세스가 처리 도중 죽었을 수 있다

    def load(self, conn):
        """활성 규칙 · 이벤트 유형을 parse.rule_refresh_sec 주기로 다시 읽는다."""
        if self.loaded_at is not None and time.monotonic() - self.loaded_at < float(setting(conn, 'parse.rule_refresh_sec')):
            return
        rows = conn.execute(
            """
            SELECT parse_rule_id, name, category, program_pattern, match_pattern, extract_pattern, field_mapping,
                   event_type_code, time_format
              FROM parse_rule WHERE is_active ORDER BY priority, parse_rule_id
            """).fetchall()
        self.rules, errors = engine.compile_rules(rows)
        if errors != self.rule_errors:  # 같은 오류를 주기마다 반복해 남기지 않는다
            for name, err in errors:
                log.error("파싱 규칙 '%s' 컴파일 실패로 건너뜀: %s", name, err)
            self.rule_errors = errors
        self.event_types = {r['event_type_code']: r['log_type_code']
                            for r in conn.execute('SELECT event_type_code, log_type_code FROM event_type')}
        self.loaded_at = time.monotonic()

    def _settings(self, conn):
        self.tz = ZoneInfo(setting(conn, 'parse.default_timezone'))
        self.skew = int(setting(conn, 'parse.clock_skew_warn_sec'))
        self.repeat_max = int(setting(conn, 'parse.repeat_expand_max'))
        self.match_max = config_value('PARSE_MATCH_MAX_BYTES')
        self.regex_timeout = settings.get_int(conn, 'parse.regex_timeout_ms', 100) / 1000  # Q19 a

    def run_batch(self):
        """배치 1회. 가져온 건수를 돌려준다."""
        try:
            return self._run_batch()
        except BaseException:
            self.suspect_mode = True  # 이 배치의 행은 다음에 1건씩 처리
            raise

    def _run_batch(self):
        counts = new_counts()
        with connect(self.config) as conn:  # 정상 종료 시 COMMIT, 예외 시 ROLLBACK (행은 PENDING 으로 남음)
            self.load(conn)
            self._settings(conn)
            rows = conn.execute(PICK_SQL, (config_value('PARSE_BATCH_SIZE'),)).fetchall()
            if not rows:
                return 0
            history = self._history(conn, [r['raw_log_id'] for r in rows])
            if self.suspect_mode:
                normal, suspects = [], rows
            else:
                normal = [r for r in rows if history[r['raw_log_id']]['inflight'] == 0]
                suspects = [r for r in rows if history[r['raw_log_id']]['inflight'] > 0]
            for r in normal:
                self._one(conn, r, None, history[r['raw_log_id']]['n'] + 1, counts)
        self.stats.add(**counts)  # 커밋된 뒤에만 집계
        self.suspect_mode = False
        # 배치 트랜잭션이 끝나 잠금이 풀린 뒤 1건씩. 표시가 적은 행부터 (범인이 다른 행을 계속 막지 않도록)
        suspects.sort(key=lambda r: history[r['raw_log_id']]['inflight'])
        for r in suspects:
            self._single(r['raw_log_id'], r['received_at'])
        return len(rows)

    def _history(self, conn, ids):
        """{raw_log_id: {'n': 최대 회차, 'inflight': 마지막 정상 종료 회차 이후의 '처리 중단' 표시 수}}.

        정상 종료 회차 = '처리 중단' 표시가 아닌 결과(SUCCESS, 일반 FAIL, 반복 처리 실패 FAIL).
        재파싱(FAIL → PENDING)하면 직전 FAIL 이 정상 종료 회차이므로 표시 수가 0 부터 다시 센다.
        """
        out = {i: {'n': 0, 'inflight': 0} for i in ids}
        for h in conn.execute(
                """
                SELECT raw_log_id, max(attempt_no) AS n,
                       count(*) FILTER (WHERE fail_reason = %(inf)s AND attempt_no > COALESCE(done, 0)) AS inflight
                  FROM (SELECT raw_log_id, attempt_no, fail_reason,
                               max(attempt_no) FILTER (WHERE fail_reason IS DISTINCT FROM %(inf)s)
                                   OVER (PARTITION BY raw_log_id) AS done
                          FROM parse_result WHERE raw_log_id = ANY(%(ids)s)) x
                 GROUP BY raw_log_id
                """, {'inf': INFLIGHT, 'ids': ids}):
            out[h['raw_log_id']] = h
        return out

    def _single(self, raw_log_id, received_at):
        """의심 행 1건: 다시 잠그고, 표시를 별도 커밋한 뒤 처리 (이 트랜잭션만 커밋)."""
        counts = new_counts()
        with connect(self.config) as conn:
            r = conn.execute(PICK_ONE_SQL, (raw_log_id, received_at)).fetchone()
            if r is None:  # 그사이 다른 파서가 처리
                return
            h = self._history(conn, [raw_log_id])[raw_log_id]
            limit = config_value('PARSE_MAX_INFLIGHT_RETRY')
            if h['inflight'] > limit:
                log.error('원본 로그 #%s: 처리 중 종료가 %d회를 넘어 FAIL 로 건너뜀', raw_log_id, limit)
                conn.execute(INSERT_RESULT_SQL, (raw_log_id, received_at, None, 'FAIL', REPEATED, h['n'] + 1))
                conn.execute(SET_STATUS_SQL, ('FAIL', raw_log_id, received_at))
                counts.update(processed=1, fail=1, errors=1)
            else:
                with connect(self.config) as mc:  # 처리 전에 커밋: 여기서 죽으면 이 표시만 남는다
                    mark = mc.execute(MARK_SQL, (raw_log_id, received_at, INFLIGHT, h['n'] + 1)).fetchone()
                self._one(conn, r, (mark['parse_result_id'], mark['created_at']), None, counts)
        self.stats.add(**counts)

    def _one(self, conn, r, mark, attempt, counts):
        """행 1건 (SAVEPOINT). mark 가 있으면 그 회차 행을 결과로 고치고, 없으면 attempt 회차로 INSERT."""
        key = (r['raw_log_id'], r['received_at'])

        def result(rule_id, status, reason):
            if mark is None:
                conn.execute(INSERT_RESULT_SQL, (*key, rule_id, status, reason, attempt))
            else:
                conn.execute(FINISH_SQL, (rule_id, status, reason, *mark))
            conn.execute(SET_STATUS_SQL, (status, *key))

        counts['processed'] += 1
        try:
            with conn.transaction():  # SAVEPOINT
                try:
                    ev = engine.parse(r['raw_message'], r['received_at'], self.rules, self.event_types, self.tz,
                                      self.skew, self.match_max, trust_time=r['from_upload'],
                                      regex_timeout=self.regex_timeout)
                except engine.ParseFail as f:
                    result(f.rule.id if f.rule else None, 'FAIL', f.reason)
                    counts['fail'] += 1
                    return
                params = []
                for extra in expand_repeat(ev['extra'], self.repeat_max):
                    e = ev | {'extra': extra}
                    params.append((ev['event_time'], *key, r['target_id'], ev['log_type_code'], ev['event_type_code'],
                                   ev['source_ip'], ev['dest_ip'], ev['dest_port'], ev['user_account'], ev['host_name'],
                                   jsonb(extra), jsonb(normalized_json(e, r))))
                with conn.cursor() as cur:
                    cur.executemany(INSERT_EVENT_SQL, params)
                result(ev['rule'].id, 'SUCCESS', None)
            counts['success'] += 1
            counts['generic'] += ev['event_type_code'] == GENERIC
        except Exception as e:  # noqa: BLE001 — 그 행만 FAIL(PARSER_ERROR)
            log.exception('원본 로그 #%s 파싱 중 오류', r['raw_log_id'])
            with conn.transaction():
                result(None, 'FAIL', truncate(f'PARSER_ERROR: {type(e).__name__}: {e}', engine.REASON_MAX))
            counts['fail'] += 1
            counts['errors'] += 1


def new_counts():
    return {'processed': 0, 'success': 0, 'fail': 0, 'generic': 0, 'errors': 0}


def expand_repeat(extra, limit):
    """rsyslog 'message repeated N times' → 이벤트 extra 목록 min(N, limit)건.

    펼치는 것은 규칙 extract_pattern 의 named group 'repeat' 에서 온 값뿐이다. 엔진이 그 값만 int 로 넣고,
    kv(_kv) 등 다른 곳에서 온 repeat 는 문자열로 extra 에 남으므로 펼치지 않는다 (1패킷 증폭 방지).
    각 extra 에 repeat_index(1부터), 상한을 넘으면 repeat_truncated=True. 펼칠 게 없으면 [extra].
    """
    n = extra.get('repeat')
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        return [extra]
    base = dict(extra)
    if n > limit:
        base['repeat_truncated'] = True
    return [base | {'repeat_index': i} for i in range(1, min(n, limit) + 1)]


def normalized_json(ev, r):
    """공통 형식 전체 문서 (normalized_event.normalized_json)."""
    return {
        'event_time': iso(ev['event_time']),
        'event_type': ev['event_type_code'],
        'log_type': ev['log_type_code'],
        'rule': {'id': ev['rule'].id, 'name': ev['rule'].name},
        **{c: ev[c] for c in engine.STD_FIELDS},
        'extra': ev['extra'],
        'syslog': {k: v for k, v in ev['header'].items() if k != 'time'},
        'raw': {'raw_log_id': r['raw_log_id'], 'received_at': iso(r['received_at']),
                'target_id': r['target_id'], 'sender_ip': r['sender_ip']},
    }


def heartbeat(config, status, message):
    try:
        with connect(config) as conn:
            conn.execute(
                """
                INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
                VALUES (%s, %s, %s, %s, %s, now())
                ON CONFLICT (service_code) DO UPDATE
                   SET status = EXCLUDED.status, version = EXCLUDED.version,
                       message = EXCLUDED.message, last_heartbeat_at = EXCLUDED.last_heartbeat_at
                """, (SERVICE_CODE, SERVICE_NAME, status, VERSION, message))
    except Exception as e:  # noqa: BLE001 — 상태 기록 실패가 파싱을 멈추면 안 된다
        log.warning('service_status 갱신 실패: %s', e)


def heartbeat_loop(config, stats, stop):
    while True:
        snap, errors = stats.snapshot()
        heartbeat(config, 'DEGRADED' if errors else 'UP', json.dumps(snap))
        try:
            with connect(config) as conn:
                interval = float(setting(conn, 'parse.heartbeat_sec'))
        except Exception:  # noqa: BLE001
            interval = config_value('PARSE_POLL_SEC')
        if stop.wait(interval):
            return


def main():
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    config = {k: getattr(Config, k) for k in dir(Config) if k.isupper()}
    stop = threading.Event()
    stats = Stats()
    parser = Parser(config, stats)
    selfwatch = SelfWatch(config, setting)

    def on_signal(signum, _frame):
        log.info('종료 신호(%s) 수신', signal.Signals(signum).name)
        stop.set()
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    hb = threading.Thread(target=heartbeat_loop, args=(config, stats, stop), name='heartbeat', daemon=True)
    hb.start()
    log.info('파서 시작')
    while not stop.is_set():
        try:
            selfwatch.run()  # SIEM 자체 이벤트 (DB 감시)
        except Exception:  # noqa: BLE001 — 커서는 그대로라 다음 주기에 다시
            log.exception('자체 이벤트(DB 감시) 처리 실패')
            stats.add(errors=1)
        try:
            n = parser.run_batch()
        except Exception:  # noqa: BLE001 — DB 연결 실패 등: 잠시 뒤 다시 (행은 PENDING 그대로)
            log.exception('파싱 배치 실패')
            stats.add(errors=1)
            n = 0
        if n < config_value('PARSE_BATCH_SIZE'):
            stop.wait(config_value('PARSE_POLL_SEC'))
    snap, _ = stats.snapshot()
    heartbeat(config, 'DOWN', json.dumps(snap))
    log.info('파서 종료: 처리 %d건', snap['processed_total'])
    return 0


if __name__ == '__main__':
    sys.exit(main())

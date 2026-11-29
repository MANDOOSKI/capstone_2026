"""3. 로그 조회 및 파싱 · 정규화 · 조회 API (기능정의서 No 55–85).

원본(raw_log) · 정규화 이벤트(normalized_event) · 파싱 결과(parse_result)는 월 단위 파티션이다.
목록 조회는 항상 파티션 키(received_at · event_time · created_at) 범위 조건을 넣어 프루닝되게 한다.
상세 조회의 ?received_at= · ?event_time= 은 목록 응답의 값(마이크로초 ISO)을 그대로 넘긴다.

파싱 규칙은 조회만 한다 (Q3). 재파싱은 parse_status 를 FAIL → PENDING 으로만 바꾸고 파서(코더 A)가 다시 처리한다.
"""
import ipaddress
import re
from datetime import date, datetime, time, timedelta, timezone

from flask import Blueprint, jsonify, request
from psycopg import errors

from database.db import get_db
from routes.collect import int_arg, page_args, service_state
from services import settings
from services.common import (KST, SEVERITIES, ApiError, audit, config_value, current_user, iso,
                             register_error_handlers, require_writable)

bp = Blueprint('logs', __name__, url_prefix='/api/logs')
register_error_handlers(bp)

MENU = '로그 조회 · 파싱'
PREVIEW = 300                       # 목록에 보이는 원문 앞부분 글자 수 (화면 표시용)
PARSE_STATUS = ('PENDING', 'SUCCESS', 'FAIL')
FAIL_CODE = re.compile(r'[A-Z][A-Z0-9_]{0,49}')   # parse_result.fail_reason 의 앞 코드 (예: NO_MATCHING_RULE)


# ───────────── 공통 조건 ─────────────

def iso_us(t):
    """마이크로초까지의 UTC ISO. 상세 조회 키(received_at · event_time)는 정확히 같아야 하므로 iso()(밀리초) 대신."""
    return None if t is None else t.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def parse_ts(s, label):
    try:
        t = datetime.fromisoformat(s.replace('Z', '+00:00'))
    except (AttributeError, ValueError):
        raise ApiError.bad_request(f'{label} 형식은 ISO-8601 입니다.') from None
    if t.tzinfo is None:
        raise ApiError.bad_request(f'{label}에 시간대가 없습니다.')
    return t


def _bound(s, label, end):
    """YYYY-MM-DD(KST 날짜, 종료일은 당일 포함) 또는 시간대가 있는 ISO 일시."""
    if not s:
        raise ApiError.bad_request(f'{label}을(를) 입력하세요.')
    if len(s) == 10:
        try:
            d = date.fromisoformat(s)
        except ValueError:
            raise ApiError.bad_request(f'{label} 형식은 YYYY-MM-DD 입니다.') from None
        return datetime.combine(d + timedelta(days=1) if end else d, time.min, KST)
    return parse_ts(s, label)


def period(conn, args):
    """필수 기간 (from, to). 최대 기간은 ui.raw_search_max_days (system_setting)."""
    start, end = _bound(args.get('from'), '시작일', False), _bound(args.get('to'), '종료일', True)
    if start >= end:
        raise ApiError.bad_request('시작일이 종료일보다 늦습니다.')
    max_days = int(settings.get(conn, 'ui.raw_search_max_days'))
    if end - start > timedelta(days=max_days):
        raise ApiError.bad_request(f'조회 기간은 최대 {max_days}일입니다.')
    return start, end, max_days


paging = page_args


def limit_time(conn):
    """이 트랜잭션의 쿼리 시간 상한 (LOGS_QUERY_TIMEOUT_MS). SET LOCAL 과 같고 값만 매개변수로 넘긴다."""
    conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(config_value('LOGS_QUERY_TIMEOUT_MS')),))


@bp.errorhandler(errors.QueryCanceled)
def query_timeout(e):
    get_db().rollback()
    return jsonify(error='검색 시간이 초과되었습니다. 기간을 줄이거나 조건을 추가하세요'), 400


def where(clauses):
    return ' WHERE ' + ' AND '.join(clauses)


def like_literal(s):
    """ILIKE 패턴에서 글자 그대로 찾도록 \\ · % · _ 이스케이프 (ESCAPE '\\')."""
    return s.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def fail_code(s):
    if s and not FAIL_CODE.fullmatch(s):
        raise ApiError.bad_request('실패 사유 코드 형식이 올바르지 않습니다.')
    return s or None


def can_see_raw(conn):
    """원문(raw_message · normalized_json) 열람 가능 여부 (Q15 a · 보안점검 D2). ADMIN · ANALYST 만, 그 밖은 숨김(fail-closed).

    원문에는 아이디 칸에 잘못 친 비밀번호(Invalid user <비밀번호>)나 URL 토큰이 들어 있을 수 있다.
    """
    user = current_user(conn)
    return user is not None and user['role'] in ('ADMIN', 'ANALYST')


def _preview(row, show):
    msg = row.pop('raw_message')
    if not show:
        return {**row, 'message': None, 'truncated': False, 'masked': True}
    return {**row, 'message': msg[:PREVIEW], 'truncated': len(msg) > PREVIEW, 'masked': False}


# ───────────── 원본 로그 (No 56–63) ─────────────

@bp.get('/raw')
def raw_list():
    conn, a = get_db(), request.args
    start, end, max_days = period(conn, a)
    clauses, args = ['r.received_at >= %s', 'r.received_at < %s'], [start, end]
    target_id = int_arg('target_id', None)
    if target_id is not None:
        clauses.append('r.target_id = %s')
        args.append(target_id)
    if a.get('log_type'):
        clauses.append('r.log_type_code = %s')
        args.append(a['log_type'])
    if a.get('parse_status'):
        if a['parse_status'] not in PARSE_STATUS:
            raise ApiError.bad_request('파싱 상태는 PENDING/SUCCESS/FAIL 중 하나입니다.')
        clauses.append('r.parse_status = %s')
        args.append(a['parse_status'])
    show = can_see_raw(conn)
    if a.get('q'):
        # 결과 유무만으로도 원문 내용을 추측할 수 있어 원문을 못 보는 역할은 검색도 막는다
        if not show:
            raise ApiError(403, '원문 검색은 분석가 이상만 사용할 수 있습니다')
        clauses.append("r.raw_message ILIKE %s ESCAPE '\\'")
        args.append(f"%{like_literal(a['q'])}%")
    cap = config_value('RAW_SEARCH_MAX_ROWS')   # 검색 결과 전체 상한 (그 이상은 조건을 좁히도록 안내)
    page, size = paging()
    w = where(clauses)
    limit_time(conn)
    total = conn.execute(f'SELECT count(*) AS n FROM (SELECT 1 FROM raw_log r{w} LIMIT %s) s',
                         [*args, cap]).fetchone()['n']
    offset = page * size
    limit = max(min(size, cap - offset), 0)
    rows = conn.execute(
        f"""
        SELECT r.raw_log_id, r.received_at, r.target_id, t.name AS target_name, r.log_type_code,
               host(r.sender_ip) AS sender_ip, r.parse_status, r.raw_message
          FROM raw_log r JOIN collect_target t ON t.target_id = r.target_id{w}
         ORDER BY r.received_at DESC, r.raw_log_id DESC LIMIT %s OFFSET %s
        """, [*args, limit, offset]).fetchall()
    content = [_preview(r | {'received_at': iso_us(r['received_at'])}, show) for r in rows]
    return jsonify(content=content, total=total, page=page, size=size,
                   capped=total >= cap, max_rows=cap, max_days=max_days)


@bp.get('/raw/<int:raw_log_id>')
def raw_get(raw_log_id):
    conn = get_db()
    received_at = parse_ts(request.args.get('received_at') or '', 'received_at')
    row = conn.execute(
        """
        SELECT r.raw_log_id, r.received_at, r.target_id, t.name AS target_name, host(t.ip_address) AS target_ip,
               r.log_type_code, host(r.sender_ip) AS sender_ip, r.job_id, r.parse_status, r.raw_message
          FROM raw_log r JOIN collect_target t ON t.target_id = r.target_id
         WHERE r.raw_log_id = %s AND r.received_at = %s
        """, (raw_log_id, received_at)).fetchone()
    if row is None:
        raise ApiError.not_found('원본 로그')
    key = (raw_log_id, row['received_at'])
    results = conn.execute(
        """
        SELECT p.attempt_no, p.status, p.fail_reason, p.created_at, p.parse_rule_id, pr.name AS rule_name
          FROM parse_result p LEFT JOIN parse_rule pr ON pr.parse_rule_id = p.parse_rule_id
         WHERE p.raw_log_id = %s AND p.raw_received_at = %s
         ORDER BY p.attempt_no, p.created_at
        """, key).fetchall()
    # ponytail: normalized_event 에 (raw_log_id) 인덱스가 없으면 전 파티션을 본다. 느리면 A 에 인덱스 요청
    events = conn.execute(
        'SELECT event_id, event_time FROM normalized_event WHERE raw_log_id = %s AND raw_received_at = %s',
        key).fetchall()
    show = can_see_raw(conn)
    return jsonify(row | {
        'raw_message': row['raw_message'] if show else None, 'masked': not show,
        'received_at': iso_us(row['received_at']),
        'parse_results': [r | {'created_at': iso(r['created_at'])} for r in results],
        'events': [{'event_id': e['event_id'], 'event_time': iso_us(e['event_time'])} for e in events],
    })


# ───────────── 정규화 이벤트 (No 64–73) ─────────────

EVENT_COLUMNS = """
    e.event_id, e.event_time, e.raw_log_id, e.raw_received_at, e.target_id, t.name AS target_name,
    e.log_type_code, e.event_type_code, et.name AS event_type_name, et.attack_type,
    host(e.source_ip) AS source_ip, host(e.dest_ip) AS dest_ip, e.dest_port, e.user_account, e.host_name,
    e.severity, e.extra
"""
EVENT_FROM = """
      FROM normalized_event e
      JOIN collect_target t ON t.target_id = e.target_id
      JOIN event_type et ON et.event_type_code = e.event_type_code
"""


# 원문을 볼 수 없는 역할(can_see_raw=False)에게 보여 줄 extra 키 (Q15 · 보안 재확인).
# extra 에는 원문 조각(URL path 의 토큰, sudo COMMAND 인자, siren summary 등)이 들어가므로
# 원문 내용이 아닌 메타데이터(프로그램 · 반복 · 시계 차이 · 감사 분류)만 허용한다. 새 키는 기본으로 숨겨진다.
VIEWER_EXTRA_KEYS = frozenset({'program', 'pid', 'repeat', 'repeat_index', 'repeat_truncated',
                               'time_skew_sec', 'claimed_time', 'action', 'menu', 'reason'})
# 로그인 실패 계열의 user_account 는 사용자가 아이디 칸에 잘못 친 비밀번호일 수 있어 숨긴다 (성공 로그인은 실제 계정)
MASK_USER_EVENT_TYPES = frozenset({'ssh_invalid_user', 'ssh_auth_failed', 'pam_auth_failure',
                                   'siren_login_failed', 'siren_account_locked'})


def _event(row, show):
    out = row | {'event_time': iso_us(row['event_time']), 'raw_received_at': iso_us(row['raw_received_at'])}
    if show:
        return out
    extra = row['extra']
    if isinstance(extra, dict):
        kept = {k: v for k, v in extra.items() if k in VIEWER_EXTRA_KEYS}
        if len(kept) != len(extra):
            out |= {'extra': kept or None, 'extra_masked': True}
    elif extra is not None:
        out |= {'extra': None, 'extra_masked': True}
    if row['event_type_code'] in MASK_USER_EVENT_TYPES and row['user_account'] is not None:
        out |= {'user_account': None, 'user_masked': True}
    return out


@bp.get('/events')
def event_list():
    conn, a = get_db(), request.args
    start, end, max_days = period(conn, a)
    clauses, args = ['e.event_time >= %s', 'e.event_time < %s'], [start, end]
    show = can_see_raw(conn)
    if a.get('user') and not show:
        # 가린 계정 값(잘못 친 비밀번호일 수 있음)을 필터 결과로 추측할 수 없게
        raise ApiError(403, '사용자 계정 검색은 분석가 이상만 사용할 수 있습니다')
    for param, col in (('event_type', 'e.event_type_code'), ('log_type', 'e.log_type_code'), ('user', 'e.user_account')):
        if a.get(param):
            clauses.append(f'{col} = %s')
            args.append(a[param])
    if a.get('source_ip'):
        try:
            ip = str(ipaddress.ip_address(a['source_ip'].strip()))
        except ValueError:
            raise ApiError.bad_request('출발지 IP 형식이 올바르지 않습니다.') from None
        clauses.append('e.source_ip = %s::inet')
        args.append(ip)
    if a.get('severity'):
        # No 70: 등급이 부여된 이벤트만 검색 대상 (= 조건이라 NULL 은 자연히 제외)
        if a['severity'] not in SEVERITIES:
            raise ApiError.bad_request(f"알 수 없는 위험 등급입니다: {a['severity']}")
        clauses.append('e.severity = %s')
        args.append(a['severity'])
    target_id = int_arg('target_id', None)
    if target_id is not None:
        clauses.append('e.target_id = %s')
        args.append(target_id)
    cap = config_value('RAW_SEARCH_MAX_ROWS')   # 원본 검색과 같은 전체 상한
    page, size = paging()
    w = where(clauses)
    limit_time(conn)
    total = conn.execute(f'SELECT count(*) AS n FROM (SELECT 1 FROM normalized_event e{w} LIMIT %s) s',
                         [*args, cap]).fetchone()['n']
    offset = page * size
    rows = conn.execute(
        f'SELECT {EVENT_COLUMNS} {EVENT_FROM}{w} ORDER BY e.event_time DESC, e.event_id DESC LIMIT %s OFFSET %s',
        [*args, max(min(size, cap - offset), 0), offset]).fetchall()
    return jsonify(content=[_event(r, show) for r in rows], total=total, page=page, size=size,
                   capped=total >= cap, max_rows=cap, max_days=max_days)


@bp.get('/events/<int:event_id>')
def event_get(event_id):
    conn = get_db()
    event_time = parse_ts(request.args.get('event_time') or '', 'event_time')
    row = conn.execute(
        f'SELECT {EVENT_COLUMNS}, e.normalized_json, e.created_at {EVENT_FROM} WHERE e.event_id = %s AND e.event_time = %s',
        (event_id, event_time)).fetchone()
    if row is None:
        raise ApiError.not_found('정규화 이벤트')
    key = (row['raw_log_id'], row['raw_received_at'])
    show = can_see_raw(conn)
    raw = conn.execute(
        'SELECT raw_message, host(sender_ip) AS sender_ip, parse_status FROM raw_log '
        'WHERE raw_log_id = %s AND received_at = %s', key).fetchone() if show else None
    rule = conn.execute(
        """
        SELECT pr.parse_rule_id, pr.name FROM parse_result p JOIN parse_rule pr ON pr.parse_rule_id = p.parse_rule_id
         WHERE p.raw_log_id = %s AND p.raw_received_at = %s AND p.status = 'SUCCESS'
         ORDER BY p.attempt_no DESC LIMIT 1
        """, key).fetchone()
    return jsonify(_event(row, show) | {
        'created_at': iso(row['created_at']),
        'raw': raw,   # 원본이 보관 기간 경과로 삭제됐거나 masked 면 None
        'normalized_json': row['normalized_json'] if show else None, 'masked': not show,
        'rule_name': rule and rule['name'],
        'parse_rule_id': rule and rule['parse_rule_id'],
    })


# ───────────── 파싱 실패 · 재파싱 (No 79–80) ─────────────

def _failure_query(conn, a, *, fail_only):
    """각 원본의 최신 회차가 FAIL 인 것. fail_only=True 면 현재 parse_status 가 FAIL 인 것만 (재파싱 대상)."""
    start, end, max_days = period(conn, a)
    clauses = ['r.received_at >= %s', 'r.received_at < %s',
               "r.parse_status = 'FAIL'" if fail_only else "r.parse_status <> 'SUCCESS'"]
    args = [start, end]
    target_id = a.get('target_id')
    if target_id not in (None, ''):
        try:
            args.append(int(target_id))
        except (TypeError, ValueError):
            raise ApiError.bad_request('target_id 값은 숫자여야 합니다.') from None
        clauses.append('r.target_id = %s')
    code = fail_code(a.get('fail_reason'))
    if code:
        clauses.append("p.fail_reason LIKE %s ESCAPE '\\'")
        args.append(like_literal(code) + '%')
    sql = f"""
          FROM raw_log r
          JOIN collect_target t ON t.target_id = r.target_id
          JOIN LATERAL (
                SELECT x.status, x.fail_reason, x.attempt_no, x.created_at
                  FROM parse_result x
                 WHERE x.raw_log_id = r.raw_log_id AND x.raw_received_at = r.received_at
                 ORDER BY x.attempt_no DESC, x.created_at DESC LIMIT 1) p ON p.status = 'FAIL'
          {where(clauses)}
    """
    return sql, args, max_days


@bp.get('/parse-failures')
def parse_failures():
    conn = get_db()
    sql, args, max_days = _failure_query(conn, request.args, fail_only=False)
    page, size = paging()
    limit_time(conn)
    total = conn.execute(f'SELECT count(*) AS n {sql}', args).fetchone()['n']
    rows = conn.execute(
        f"""
        SELECT r.raw_log_id, r.received_at, r.target_id, t.name AS target_name, r.log_type_code,
               r.parse_status, p.fail_reason, p.attempt_no, p.created_at AS failed_at, r.raw_message
        {sql} ORDER BY r.received_at DESC, r.raw_log_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    # 실패 사유 코드별 건수 (화면 필터 선택지)
    reasons = conn.execute(
        f"SELECT substring(p.fail_reason from '^[A-Z][A-Z0-9_]*') AS code, count(*) AS n {sql} GROUP BY 1 ORDER BY 2 DESC",
        args).fetchall()
    show = can_see_raw(conn)
    content = [_preview(r | {'received_at': iso_us(r['received_at']), 'failed_at': iso(r['failed_at'])}, show) for r in rows]
    return jsonify(content=content, total=total, page=page, size=size, max_days=max_days,
                   reasons=[r for r in reasons if r['code']])


@bp.post('/reparse')
def reparse():
    conn = get_db()
    require_writable(conn)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError.bad_request('입력값을 확인하세요.')
    limit = int(settings.get(conn, 'parse.retry_max_rows'))
    if 'items' in data:
        items = data['items']
        if not isinstance(items, list) or not items:
            raise ApiError.bad_request('다시 파싱할 항목을 선택하세요.')
        if len(items) > limit:
            raise ApiError.bad_request(f'한 번에 최대 {limit}건까지 다시 파싱할 수 있습니다.')
        try:
            ids = [int(i['raw_log_id']) for i in items]
            ats = [parse_ts(i['received_at'], 'received_at') for i in items]
        except (KeyError, TypeError, ValueError):
            raise ApiError.bad_request('항목 형식은 {raw_log_id, received_at} 입니다.') from None
        n = conn.execute(
            """
            UPDATE raw_log r SET parse_status = 'PENDING'
              FROM unnest(%s::bigint[], %s::timestamptz[]) AS k(id, at)
             WHERE r.raw_log_id = k.id AND r.received_at = k.at AND r.parse_status = 'FAIL'
            """, (ids, ats)).rowcount
        cond = {'items': len(items)}
    else:
        sql, args, _ = _failure_query(conn, data, fail_only=True)
        n = conn.execute(f'SELECT count(*) AS n {sql}', args).fetchone()['n']
        if n > limit:
            raise ApiError.bad_request(f'조건에 맞는 실패 로그가 {n}건입니다. 한 번에 최대 {limit}건까지 다시 파싱할 수 있습니다.')
        n = conn.execute(
            f"""
            UPDATE raw_log SET parse_status = 'PENDING'
             WHERE parse_status = 'FAIL' AND received_at >= %s AND received_at < %s
               AND (raw_log_id, received_at) IN (SELECT r.raw_log_id, r.received_at {sql})
            """, [args[0], args[1], *args]).rowcount
        cond = {k: data.get(k) for k in ('from', 'to', 'target_id', 'fail_reason')}
    audit(conn, MENU, 'REPARSE', 'raw_log', None, None, {'condition': cond, 'count': n}, f'파싱 재처리 {n}건')
    return jsonify(requested=n)


# ───────────── 변환 결과 (No 84–85) ─────────────

@bp.get('/parse-results')
def parse_results():
    conn, a = get_db(), request.args
    start, end, max_days = period(conn, a)
    base, args = ['p.created_at >= %s', 'p.created_at < %s'], [start, end]
    summary_where = where(base)
    clauses = list(base)
    if a.get('status'):
        if a['status'] not in ('SUCCESS', 'FAIL'):
            raise ApiError.bad_request('결과는 SUCCESS/FAIL 중 하나입니다.')
        clauses.append('p.status = %s')
        args.append(a['status'])
    rule_id = int_arg('rule_id', None)
    if rule_id is not None:
        clauses.append('p.parse_rule_id = %s')
        args.append(rule_id)
    page, size = paging()
    w = where(clauses)
    limit_time(conn)
    total = conn.execute(f'SELECT count(*) AS n FROM parse_result p{w}', args).fetchone()['n']
    rows = conn.execute(
        f"""
        SELECT p.parse_result_id, p.created_at, p.raw_log_id, p.raw_received_at, p.status, p.fail_reason,
               p.attempt_no, p.parse_rule_id, pr.name AS rule_name, r.target_id, t.name AS target_name, r.raw_message
          FROM (SELECT * FROM parse_result p{w} ORDER BY p.created_at DESC, p.parse_result_id DESC LIMIT %s OFFSET %s) p
          LEFT JOIN parse_rule pr ON pr.parse_rule_id = p.parse_rule_id
          LEFT JOIN raw_log r ON r.raw_log_id = p.raw_log_id AND r.received_at = p.raw_received_at
          LEFT JOIN collect_target t ON t.target_id = r.target_id
         ORDER BY p.created_at DESC, p.parse_result_id DESC
        """, [*args, size, page * size]).fetchall()
    show = can_see_raw(conn)
    content = [_preview(r | {'raw_message': r['raw_message'] or '', 'created_at': iso(r['created_at']),
                             'raw_received_at': iso_us(r['raw_received_at'])}, show) for r in rows]
    # 상단 요약: 기간 내 성공 · 실패 건수와 규칙별 건수 (결과 · 규칙 조건은 적용하지 않음)
    s = conn.execute(
        f"""SELECT count(*) FILTER (WHERE p.status = 'SUCCESS') AS success,
                   count(*) FILTER (WHERE p.status = 'FAIL') AS fail FROM parse_result p{summary_where}""",
        [start, end]).fetchone()
    by_rule = conn.execute(
        f"""
        SELECT p.parse_rule_id, pr.name AS rule_name,
               count(*) FILTER (WHERE p.status = 'SUCCESS') AS success,
               count(*) FILTER (WHERE p.status = 'FAIL') AS fail
          FROM parse_result p LEFT JOIN parse_rule pr ON pr.parse_rule_id = p.parse_rule_id{summary_where}
         GROUP BY p.parse_rule_id, pr.name ORDER BY count(*) DESC
        """, [start, end]).fetchall()
    return jsonify(content=content, total=total, page=page, size=size, max_days=max_days,
                   summary={'success': s['success'], 'fail': s['fail'], 'by_rule': by_rule})


# ───────────── 규칙 · 코드 · 파서 상태 ─────────────

@bp.get('/rules')
def rule_list():
    # 정규식(형식 식별 · 필드 추출 패턴)은 ADMIN · ANALYST 만 (보안점검 L5). VIEWER 는 이름 · 유형 · 우선순위만
    conn = get_db()
    cols = ', match_pattern, extract_pattern, time_format' if can_see_raw(conn) else ''
    return jsonify(conn.execute(
        f"""
        SELECT parse_rule_id, name, category, log_type_code, event_type_code, priority, is_active{cols}
          FROM parse_rule ORDER BY priority, parse_rule_id
        """).fetchall())


@bp.get('/targets')
def target_options():
    """로그 조회 대상 필터용. 수집 대상 화면에서 숨기는 내부 대상(SIEM 자체 기록)도 포함한다."""
    return jsonify(get_db().execute(
        'SELECT target_id, name, host(ip_address) AS ip_address FROM collect_target '
        'WHERE deleted_at IS NULL ORDER BY target_id').fetchall())


@bp.get('/event-types')
def event_types():
    return jsonify(get_db().execute(
        'SELECT event_type_code, name, log_type_code, attack_type, default_severity '
        'FROM event_type ORDER BY log_type_code, event_type_code').fetchall())


@bp.get('/parser/status')
def parser_status():
    conn = get_db()
    stale = int(settings.get(conn, 'parse.heartbeat_stale_sec'))
    return jsonify(parser=service_state(conn, 'PARSER', stale), stale_sec=stale)

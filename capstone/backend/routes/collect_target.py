"""2. 로그 수집 관리 · 수집 대상 관리 (기능정의서 No 26–36, TB_06 collect_target).

유실된 원본을 저장소의 collect_target.cpython-310.pyc(문자열·함수 구성)와
docs/siren_수집대상관리_만들기.md 14단계 기준으로 복원했다.
"""
import ipaddress
import re
from datetime import datetime
from urllib.parse import urlsplit

from croniter import croniter, CroniterBadDateError
from flask import Blueprint, request, jsonify
from psycopg import errors, IntegrityError, DataError

from collector import netpolicy   # 판정 규칙은 수집기와 한 곳에서 (flask 비의존 모듈)
from database.db import get_db
from services import settings
from services.common import (KST, ApiError, audit as common_audit, config_value, current_user_id,
                             register_error_handlers, require_admin)

bp = Blueprint('collect_target', __name__, url_prefix='/api')
# ApiError · 예상 못 한 예외 처리. 아래 UniqueViolation · IntegrityError · DataError 핸들러는
# 예외 클래스 MRO 순으로 더 구체적인 쪽이 먼저 선택되므로 그대로 우선 적용된다.
register_error_handlers(bp)

COLUMNS = ('name', 'ip_address', 'description', 'log_type_code', 'collect_method',
           'syslog_protocol', 'syslog_port', 'api_url', 'api_credential_ref',
           'collect_cron', 'is_active')

SELECT_SQL = """
    SELECT t.target_id, t.name, host(t.ip_address) AS ip_address, t.description,
           t.log_type_code, l.name AS log_type_name, t.collect_method,
           t.syslog_protocol, t.syslog_port, t.api_url, t.api_credential_ref,
           t.collect_cron, t.is_active, t.last_collected_at, t.created_at, t.updated_at
    FROM collect_target t
    JOIN log_type l ON l.log_type_code = t.log_type_code
    WHERE t.deleted_at IS NULL
"""


def fetch_one(target_id):
    return get_db().execute(SELECT_SQL + ' AND t.target_id = %s', (target_id,)).fetchone()


def audit(action, target_id, before, after, summary):
    # 작업자(user_id)는 로그인 세션에서 (services.common.audit)
    common_audit(get_db(), '수집 대상 관리', action, 'collect_target', target_id, before, after, summary)


INTERNAL_TARGET = '시스템 내부 수집 대상은 변경할 수 없습니다'


def self_target_name(conn):
    """파서가 자동으로 만드는 SIEM 자체 기록용 내부 수집 대상 이름 (Q16). 08 적용 전이면 config 기본값.

    이름을 바꾸거나 지우면 파서가 같은 이름으로 새로 만들어 혼란이 생기므로 웹에서는 숨기고 변경을 거절한다.
    """
    try:
        return settings.get(conn, 'parse.self_target_name')
    except KeyError:
        return config_value('SELF_TARGET_NAME_DEFAULT')


def validate(data, target_id=None):
    v = {c: data.get(c) for c in COLUMNS}
    if not v['name']:
        return None, 'name은 필수입니다'
    if str(v['name']).strip() == self_target_name(get_db()):
        return None, '이 이름은 시스템 내부 수집 대상이 사용합니다'
    try:
        ipaddress.ip_address(str(v['ip_address']))
    except ValueError:
        return None, 'ip_address 형식이 올바르지 않습니다'
    if v['collect_method'] == 'SYSLOG':
        if v['syslog_protocol'] not in ('UDP', 'TCP', 'TLS'):
            return None, 'syslog_protocol은 UDP/TCP/TLS 중 하나입니다'
        v['syslog_port'] = v['syslog_port'] or int(settings.get(get_db(), 'collect.syslog_default_port'))
    if v['collect_method'] == 'REST_API':
        url = urlsplit(str(v['api_url'] or ''))
        if url.scheme not in ('http', 'https') or not url.netloc:
            return None, 'api_url은 http:// 또는 https:// 주소여야 합니다'
        # SSRF 사전 안내 (Q16): IP 리터럴만 판정한다. 도메인은 DNS 가 바뀔 수 있어 수집기가 연결 직전에 판정
        try:
            host, port = url.hostname, url.port or (443 if url.scheme == 'https' else 80)
            ipaddress.ip_address(host)
        except ValueError:
            host = None   # 도메인 이름 (포트 형식 오류는 수집기가 오류로 기록)
        if host and not netpolicy.ip_allowed(
                host, port, netpolicy.parse_allowlist(config_value('REST_ALLOWED_PRIVATE'))[0])[0]:
            return None, '내부망 주소는 허용 목록(REST_ALLOWED_PRIVATE)에 등록된 경우에만 사용할 수 있습니다'
        cron = str(v['collect_cron'] or '').strip()
        if err := cron_error(cron):
            return None, err
        v['collect_cron'] = cron
        # 토큰 원문은 .env 에만 둔다. 참조 이름을 접두사로 묶어 다른 환경변수(DB_PASSWORD 등)를 가리키지 못하게 한다
        ref = str(v['api_credential_ref'] or '').strip() or None
        prefix = config_value('REST_TOKEN_PREFIX')
        if ref and not re.fullmatch(re.escape(prefix) + r'[A-Z0-9_]{1,50}', ref):   # collector/sources.py 와 같은 식
            return None, f'인증 참조 이름은 {prefix}으로 시작하는 대문자·숫자·_만 쓸 수 있습니다'
        v['api_credential_ref'] = ref
    if v['is_active'] is None:
        v['is_active'] = True
    # Q4: 활성 SYSLOG 대상은 IP당 1개 (수신 패킷 출발지 IP로 대상을 찾기 때문). DB 부분 유니크 인덱스와 같은 조건
    if v['collect_method'] == 'SYSLOG' and v['is_active'] and get_db().execute(
            """SELECT 1 FROM collect_target
                WHERE deleted_at IS NULL AND is_active AND collect_method = 'SYSLOG'
                  AND ip_address = %s::inet AND target_id IS DISTINCT FROM %s""",
            (str(v['ip_address']), target_id)).fetchone():
        raise ApiError(409, SYSLOG_IP_DUPLICATE)
    return v, None


SYSLOG_IP_DUPLICATE = '이 IP로 등록된 Syslog 수집 대상이 이미 있습니다'


def cron_error(expr):
    """cron 식 오류 문구. 정상이면 None. is_valid 를 통과해도 실행 시각이 없는 식(예: 0 0 30 2 *)은 거절."""
    if not expr or len(expr) > 50 or not croniter.is_valid(expr):   # 50: collect_cron 컬럼 길이
        return 'collect_cron 형식이 올바르지 않습니다 (예: 0 2 * * *)'
    try:
        croniter(expr, datetime.now(KST)).get_next(datetime)
    except CroniterBadDateError:
        return '실행될 수 없는 일정입니다'
    return None


@bp.errorhandler(errors.UniqueViolation)
def duplicate_name(e):
    get_db().rollback()
    if e.diag.constraint_name == 'uq_collect_target_syslog_ip':   # 동시 등록이 위 검사를 함께 통과한 경우
        return jsonify(error=SYSLOG_IP_DUPLICATE), 409
    return jsonify(error='이미 같은 이름의 수집 대상이 있습니다'), 409


@bp.errorhandler(IntegrityError)
@bp.errorhandler(DataError)
def bad_value(e):
    get_db().rollback()
    return jsonify(error='입력 값이 올바르지 않습니다 (로그 유형, 수집 방식, 포트 등)'), 400


@bp.get('/log-types')
def list_log_types():
    rows = get_db().execute('SELECT * FROM log_type ORDER BY sort_order, log_type_code').fetchall()
    return jsonify(rows)


@bp.get('/collect-targets')
def list_targets():
    # 내부 대상은 수집 대상 화면에서 숨긴다 (로그 조회 대상 목록은 /api/logs/targets)
    return jsonify(get_db().execute(SELECT_SQL + ' AND t.name <> %s ORDER BY t.target_id',
                                    (self_target_name(get_db()),)).fetchall())


@bp.get('/collect-targets/<int:target_id>')
def get_target(target_id):
    row = fetch_one(target_id)
    if row is None:
        return jsonify(error='수집 대상이 없습니다'), 404
    return jsonify(row)


@bp.post('/collect-targets')
def create_target():
    require_admin(get_db())   # Q15: 수집 대상은 설정 → ADMIN 만
    v, err = validate(request.get_json(silent=True) or {})
    if err:
        return jsonify(error=err), 400
    cols = ', '.join(COLUMNS)
    params = ', '.join(f'%({c})s' for c in COLUMNS)
    target_id = get_db().execute(
        f'INSERT INTO collect_target ({cols}, created_by) VALUES ({params}, %(created_by)s) RETURNING target_id',
        v | {'created_by': current_user_id(get_db())}
    ).fetchone()['target_id']
    after = fetch_one(target_id)
    audit('CREATE', target_id, None, after, f"수집 대상 '{after['name']}' 등록")
    return jsonify(after), 201


@bp.put('/collect-targets/<int:target_id>')
def update_target(target_id):
    require_admin(get_db())   # Q15: 수집 대상은 설정 → ADMIN 만
    before = fetch_one(target_id)
    if before is None:
        return jsonify(error='수집 대상이 없습니다'), 404
    if before['name'] == self_target_name(get_db()):
        return jsonify(error=INTERNAL_TARGET), 400
    v, err = validate(request.get_json(silent=True) or {}, target_id)
    if err:
        return jsonify(error=err), 400
    sets = ', '.join(f'{c} = %({c})s' for c in COLUMNS)
    get_db().execute(
        f'UPDATE collect_target SET {sets}, updated_at = now() WHERE target_id = %(id)s',
        v | {'id': target_id})
    after = fetch_one(target_id)
    audit('UPDATE', target_id, before, after, f"수집 대상 '{after['name']}' 수정")
    return jsonify(after)


@bp.delete('/collect-targets/<int:target_id>')
def delete_target(target_id):
    require_admin(get_db())   # Q15: 수집 대상은 설정 → ADMIN 만
    before = fetch_one(target_id)
    if before is None:
        return jsonify(error='수집 대상이 없습니다'), 404
    if before['name'] == self_target_name(get_db()):
        return jsonify(error=INTERNAL_TARGET), 400
    get_db().execute(
        'UPDATE collect_target SET deleted_at = now(), is_active = FALSE WHERE target_id = %s',
        (target_id,))
    audit('DELETE', target_id, before, None, f"수집 대상 '{before['name']}' 삭제")
    return '', 204

"""2. 로그 수집 관리 · 수집 대상 관리 (기능정의서 No 26–36, TB_06 collect_target).

유실된 원본을 저장소의 collect_target.cpython-310.pyc(문자열·함수 구성)와
docs/siren_수집대상관리_만들기.md 14단계 기준으로 복원했다.
"""
import ipaddress

from flask import Blueprint, request, jsonify
from psycopg import errors, IntegrityError, DataError

from database.db import get_db
from services import settings
from services.common import audit as common_audit, current_user_id, register_error_handlers, require_writable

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


def validate(data):
    v = {c: data.get(c) for c in COLUMNS}
    if not v['name']:
        return None, 'name은 필수입니다'
    try:
        ipaddress.ip_address(str(v['ip_address']))
    except ValueError:
        return None, 'ip_address 형식이 올바르지 않습니다'
    if v['collect_method'] == 'SYSLOG':
        if v['syslog_protocol'] not in ('UDP', 'TCP', 'TLS'):
            return None, 'syslog_protocol은 UDP/TCP/TLS 중 하나입니다'
        v['syslog_port'] = v['syslog_port'] or int(settings.get(get_db(), 'collect.syslog_default_port'))
    if v['is_active'] is None:
        v['is_active'] = True
    return v, None


@bp.errorhandler(errors.UniqueViolation)
def duplicate_name(e):
    get_db().rollback()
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
    return jsonify(get_db().execute(SELECT_SQL + ' ORDER BY t.target_id').fetchall())


@bp.get('/collect-targets/<int:target_id>')
def get_target(target_id):
    row = fetch_one(target_id)
    if row is None:
        return jsonify(error='수집 대상이 없습니다'), 404
    return jsonify(row)


@bp.post('/collect-targets')
def create_target():
    require_writable(get_db())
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
    require_writable(get_db())
    before = fetch_one(target_id)
    if before is None:
        return jsonify(error='수집 대상이 없습니다'), 404
    v, err = validate(request.get_json(silent=True) or {})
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
    require_writable(get_db())
    before = fetch_one(target_id)
    if before is None:
        return jsonify(error='수집 대상이 없습니다'), 404
    get_db().execute(
        'UPDATE collect_target SET deleted_at = now(), is_active = FALSE WHERE target_id = %s',
        (target_id,))
    audit('DELETE', target_id, before, None, f"수집 대상 '{before['name']}' 삭제")
    return '', 204

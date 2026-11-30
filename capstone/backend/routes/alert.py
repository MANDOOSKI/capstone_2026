"""경보 관리 (AlertsPage · WBS 5.4 · No 142–152)."""
from flask import Blueprint, jsonify, request

from database.db import get_db
from services import alerts
from routes.collect import page_args
from services.common import ApiError, register_error_handlers, require_writable

bp = Blueprint('alert', __name__, url_prefix='/api/alerts')
register_error_handlers(bp)


def body():
    data = request.get_json(silent=True)
    if data is None:
        raise ApiError.bad_request('입력값을 확인하세요.')
    return data


def int_arg(name, default):
    v = request.args.get(name)
    if v in (None, ''):
        return default
    try:
        return int(v)
    except ValueError:
        raise ApiError.bad_request(f'{name} 값은 숫자여야 합니다.') from None


# 경보 목록 · 검색 (No 146, 152). 최신순.
# 예: GET /api/alerts?status=NEW&is_false_positive=true&severity=HIGH&from=2026-11-23&to=2026-11-24 (날짜는 KST)
@bp.get('')
def alert_list():
    cond = alerts.parse_search(request.args)
    page, size = page_args()   # 영역5 보강(L1): page * size 상한 (큰 OFFSET 차단)
    return jsonify(alerts.search(get_db(), cond, page, size))


# 상태 필터 칩 건수 (전체 · 미확인 · 확인 · 처리 완료 · 오탐). 위험 등급 · 기간 조건만 적용
@bp.get('/summary')
def alert_summary():
    return jsonify(alerts.summary(get_db(), alerts.parse_search(request.args)))


@bp.get('/<int:alert_id>')
def alert_get(alert_id):
    return jsonify(alerts.get(get_db(), alert_id))


@bp.get('/<int:alert_id>/history')
def alert_history(alert_id):
    return jsonify(alerts.histories(get_db(), alert_id))


# 상태 변경 (No 148: 미확인 → 확인 → 처리 완료, 한 단계씩). 본문: {"status": "ACK"|"RESOLVED"}
@bp.patch('/<int:alert_id>/status')
def alert_status(alert_id):
    status = body().get('status')
    conn = get_db()
    require_writable(conn)
    return jsonify(alerts.change_status(conn, alert_id, status))


# 오탐 지정 · 해제 (No 150). 본문: {"is_false_positive": true|false, "comment": "사유(선택)"}
@bp.patch('/<int:alert_id>/false-positive')
def alert_false_positive(alert_id):
    data = body()
    fp, comment = data.get('is_false_positive', False), data.get('comment')
    if not isinstance(fp, bool) or (comment is not None and not isinstance(comment, str)):
        raise ApiError.bad_request('입력값을 확인하세요.')
    conn = get_db()
    require_writable(conn)
    return jsonify(alerts.set_false_positive(conn, alert_id, fp, comment))

"""탐지 결과 (RulesPage '탐지 결과' 탭 · WBS 5.3 · No 137–141)."""
from flask import Blueprint, jsonify, request

from database.db import get_db
from services import threats
from routes.collect import page_args
from services.common import ApiError, register_error_handlers

bp = Blueprint('threat_event', __name__, url_prefix='/api/threats')
register_error_handlers(bp)


def int_arg(name, default=None):
    v = request.args.get(name)
    if v in (None, ''):
        return default
    try:
        return int(v)
    except ValueError:
        raise ApiError.bad_request(f'{name} 값은 숫자여야 합니다.') from None


# 탐지된 위협 목록 (No 139: 탐지 시각 · 규칙 · 위험 등급). 예: GET /api/threats?severity=HIGH&page=0&size=50
@bp.get('')
def threat_list():
    page, size = page_args()   # 영역5 보강(L1): page * size 상한 (큰 OFFSET 차단)
    return jsonify(threats.search(
        get_db(), rule_id=int_arg('rule_id'), severity=request.args.get('severity') or None,
        page=page, size=size))


# 탐지 근거 및 관련 로그 원문 (No 141). logs = 관련 로그 원문 건수 (기본 3, 최대 100)
@bp.get('/<int:threat_id>')
def threat_detail(threat_id):
    logs = min(max(int_arg('logs', threats.DETAIL_LOGS), 1), 100)
    return jsonify(threats.detail(get_db(), threat_id, logs))

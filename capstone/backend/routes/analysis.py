"""4. 로그 분석 및 위험 등급 관리 (기능정의서 No 86–116)."""
from flask import Blueprint, jsonify, request

from database.db import get_db
from routes.collect import int_arg, page_args
from routes.logs import limit_time, period
from services import analysis, threats
from services.common import ApiError, register_error_handlers

bp = Blueprint('analysis', __name__, url_prefix='/api/analysis')
register_error_handlers(bp)


def body():
    data = request.get_json(silent=True)
    if data is None:   # 본문 생략 (승인 · 반려 의견은 선택)
        return {}
    if not isinstance(data, dict):
        raise ApiError.bad_request('입력값을 확인하세요.')
    return data


# 분석 결과 목록 (No 112–116). 기간 필수(/api/logs/events 와 같음, 탐지 시각 기준). 예: ?from=2026-11-01&to=2026-11-30&severity=HIGH
@bp.get('/threats')
def threat_list():
    conn, a = get_db(), request.args
    start, end, _ = period(conn, a)
    page, size = page_args()
    return jsonify(analysis.search(conn, start, end, a.get('log_type') or None, a.get('severity') or None, page, size))


# 위협 상세 + 3줄 요약 + 재정의 이력. logs = 관련 로그 원문 건수 (기본 3, 최대 100)
@bp.get('/threats/<int:threat_id>')
def threat_detail(threat_id):
    logs = min(max(int_arg('logs', threats.DETAIL_LOGS), 1), 100)
    conn = get_db()
    limit_time(conn)   # 보안점검 4: 요약 지연 생성 · 관련 로그 조회 시간 상한 (LOGS_QUERY_TIMEOUT_MS)
    return jsonify(analysis.detail(conn, threat_id, logs))


# 연관 이벤트 (No 92–94). by=ip|user, 위협 전후 analysis.related_window_hours 시간
@bp.get('/threats/<int:threat_id>/related')
def threat_related(threat_id):
    _, size = page_args()
    conn = get_db()
    limit_time(conn)   # 보안점검 4
    return jsonify(analysis.related(conn, threat_id, request.args.get('by') or 'ip', size))


# 재정의 요청. 본문: {"to_severity": "HIGH", "reason": "..."}
@bp.post('/threats/<int:threat_id>/overrides')
def override_request(threat_id):
    data = body()
    return jsonify(analysis.request_override(get_db(), threat_id, data.get('to_severity'), data.get('reason'))), 201


# 재정의 요청 목록. status=PENDING|APPROVED|REJECTED|CANCELED|ALL (기본 ALL)
@bp.get('/overrides')
def override_list():
    page, size = page_args()
    return jsonify(analysis.override_list(get_db(), request.args.get('status') or 'ALL', page, size))


# 승인 · 반려 (ADMIN, 요청자 본인 제외). 본문: {"comment": "선택"}
@bp.post('/overrides/<int:override_id>/approve')
def override_approve(override_id):
    return jsonify(analysis.approve(get_db(), override_id, body().get('comment')))


@bp.post('/overrides/<int:override_id>/reject')
def override_reject(override_id):
    return jsonify(analysis.reject(get_db(), override_id, body().get('comment')))


# 요청자 본인 취소 (본문 없음 또는 {})
@bp.post('/overrides/<int:override_id>/cancel')
def override_cancel(override_id):
    return jsonify(analysis.cancel(get_db(), override_id))

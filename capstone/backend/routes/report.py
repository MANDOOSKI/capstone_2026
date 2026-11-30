"""7. 보고서 관리 (기능정의서 No 187–212). 모든 기능 ANALYST 이상 (VIEWER 403)."""
from urllib.parse import quote

from flask import Blueprint, Response, jsonify, request
from psycopg import errors

from database.db import get_db
from routes.collect import page_args
from services import report
from services.common import register_error_handlers

bp = Blueprint('report', __name__, url_prefix='/api/reports')
register_error_handlers(bp)


@bp.errorhandler(errors.QueryCanceled)
def query_timeout(e):
    get_db().rollback()
    return jsonify(error='보고서 생성 시간이 초과되었습니다. 기간이나 항목을 줄여 다시 시도하세요.'), 503


def attachment(name, mimetype, content):
    """ASCII filename + RFC 5987 filename* (이름은 ASCII 지만 형식을 맞춘다)."""
    resp = Response(content, mimetype=mimetype)
    ascii_name = name.encode('ascii', 'replace').decode().replace('"', '')
    resp.headers['Content-Disposition'] = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}"
    resp.headers['Cache-Control'] = 'no-store'
    return resp


# 미리 보기 (이력 기록 없음). 예: ?period_type=WEEKLY&date=2026-11-25&items=EVENT_STATS,TOP_IPS
@bp.get('/preview')
def preview():
    a = request.args
    data = report.preview(get_db(), a.get('period_type'), a.get('date'), a.get('items') or '')
    return jsonify({k: v for k, v in data.items() if k != 'items'})


# 생성 · 내려받기. 본문: {"period_type", "date", "items": [...], "format": "PDF"|"CSV"}
@bp.post('')
def create():
    return attachment(*report.generate(get_db(), request.get_json(silent=True)))


@bp.get('')
def history():
    page, size = page_args()
    return jsonify(report.history(get_db(), page, size))


# 저장된 조건으로 다시 만들어 내려받기
@bp.get('/<int:report_id>/download')
def download(report_id):
    return attachment(*report.download(get_db(), report_id))

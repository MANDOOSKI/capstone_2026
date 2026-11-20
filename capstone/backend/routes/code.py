"""공통 코드 (RulesPage 규칙 등록 폼의 로그 유형 · 이벤트 유형 선택 목록)."""
from flask import Blueprint, jsonify

from database.db import get_db
from services.common import register_error_handlers

bp = Blueprint('code', __name__, url_prefix='/api/codes')
register_error_handlers(bp)


@bp.get('/log-types')
def log_types():
    rows = get_db().execute('SELECT * FROM log_type ORDER BY sort_order, log_type_code').fetchall()
    return jsonify([{'log_type_code': r['log_type_code'], 'name': r['name']} for r in rows])


@bp.get('/event-types')
def event_types():
    rows = get_db().execute('SELECT * FROM event_type ORDER BY log_type_code, event_type_code').fetchall()
    return jsonify([{
        'event_type_code': r['event_type_code'], 'name': r['name'], 'log_type_code': r['log_type_code'],
        'attack_type': r['attack_type'], 'mitre_technique': r['mitre_technique'],
        'default_severity': r['default_severity'],
    } for r in rows])

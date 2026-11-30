"""위협 탐지 규칙 (RulesPage '탐지 규칙' 탭 · WBS 5.1 · No 118–129)."""
from flask import Blueprint, jsonify, request

from database.db import get_db
from services import rules
from services.common import ApiError, register_error_handlers, require_admin

bp = Blueprint('detection_rule', __name__, url_prefix='/api/rules')
register_error_handlers(bp)


def body():
    data = request.get_json(silent=True)
    if data is None:
        raise ApiError.bad_request('입력값을 확인하세요.')
    return data


# 규칙 목록 (No 123: 이름 · 조건 · 활성 상태)
@bp.get('')
def rule_list():
    return jsonify(rules.list_rules(get_db()))


@bp.get('/<int:rule_id>')
def rule_get(rule_id):
    return jsonify(rules.get_rule(get_db(), rule_id))


# 규칙 등록 (No 119–121)
@bp.post('')
def rule_create():
    conn = get_db()
    require_admin(conn)   # 영역5 보강(D1): 규칙은 설정 → ADMIN 만 (명세서 역할 정의 · Q15 와 같은 원칙)
    return jsonify(rules.create_rule(conn, body())), 201


# 규칙 수정 (No 124–125: version +1, 관리자 이력 기록)
@bp.put('/<int:rule_id>')
def rule_update(rule_id):
    conn = get_db()
    require_admin(conn)   # 영역5 보강(D1): 규칙은 설정 → ADMIN 만 (명세서 역할 정의 · Q15 와 같은 원칙)
    return jsonify(rules.update_rule(conn, rule_id, body()))


# 활성화 / 비활성화 (No 128–129). 본문: {"is_active": true|false}
@bp.patch('/<int:rule_id>/active')
def rule_active(rule_id):
    active = body().get('is_active')
    if not isinstance(active, bool):
        raise ApiError.bad_request('is_active 값은 true 또는 false 여야 합니다.')
    conn = get_db()
    require_admin(conn)   # 영역5 보강(D1): 규칙은 설정 → ADMIN 만 (명세서 역할 정의 · Q15 와 같은 원칙)
    return jsonify(rules.set_active(conn, rule_id, active))


# 규칙 삭제 (No 126–127: 논리 삭제, 관리자 이력 기록)
@bp.delete('/<int:rule_id>')
def rule_delete(rule_id):
    conn = get_db()
    require_admin(conn)   # 영역5 보강(D1): 규칙은 설정 → ADMIN 만 (명세서 역할 정의 · Q15 와 같은 원칙)
    rules.delete_rule(conn, rule_id)
    return '', 204

"""8. 시스템 설정 (기능정의서 No 213–238).

/api/settings: 설정값(ADMIN) · 경보 정책 · 임계값 요약(읽기는 모든 역할, 변경은 ADMIN) · 내 화면 설정(모든 역할)
/api/system:   상태(모든 역할) · 저장 공간 · 관리자 작업 이력 · 로그인 이력(ADMIN)
"""
import json
import re

import click
from flask import Blueprint, jsonify, request

from database.db import get_db
from routes.collect import page_args
from routes.logs import limit_time, period
from services import retention, sysconfig
from services.common import ApiError, register_error_handlers, require_admin

bp = Blueprint('settings', __name__, url_prefix='/api/settings')
register_error_handlers(bp)
system_bp = Blueprint('system', __name__, url_prefix='/api/system')
register_error_handlers(system_bp)


_KEY = re.compile(r'[a-z0-9_.]{1,100}')


def setting_key(key):
    """설정 키 형식 검사 (SQL 전에). NUL 등 이상한 글자가 있으면 없는 설정과 같게 404."""
    if not _KEY.fullmatch(key):
        raise ApiError.not_found('설정')
    return key


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError.bad_request('입력값을 확인하세요.')
    return data


# ───────────── 설정값 ─────────────

# 모든 키 + 검증 메타데이터 (고급 설정 표). value 는 JSON 값 그대로 (예: 90, "03:00")
@bp.get('')
def setting_list():
    return jsonify(sysconfig.list_settings(get_db()))


# 설정 하나 변경. 본문: {"value": 90}
@bp.put('/<string:key>')
def setting_update(key):
    data = body()
    if 'value' not in data:
        raise ApiError.bad_request('value 를 입력하세요.')
    result, code = sysconfig.update_setting(get_db(), setting_key(key), data['value'])
    return jsonify(result), code   # 202 = 단축 예약 (log.retention_days 등, 유예 뒤 적용)


# 단축 예약 취소 (ADMIN). 본문 없음 (DELETE 는 전역 가드의 JSON 강제 대상이 아니다)
@bp.delete('/<string:key>/pending')
def setting_cancel_pending(key):
    return jsonify(sysconfig.cancel_pending(get_db(), setting_key(key)))


# ───────────── 경보 정책 · 임계값 요약 ─────────────

@bp.get('/alert-policy')
def alert_policy_get():
    return jsonify(sysconfig.alert_policy(get_db()))


# 본문: {"content": [{"severity": "MEDIUM", "alert_mode": "THRESHOLD", "threshold_count": 3, "threshold_window_sec": 3600}]}
@bp.put('/alert-policy')
def alert_policy_put():
    return jsonify(sysconfig.update_alert_policy(get_db(), body()))


@bp.get('/thresholds')
def thresholds():
    return jsonify(sysconfig.thresholds(get_db()))


# ───────────── 내 화면 설정 ─────────────

@bp.get('/preferences')
def preferences_get():
    return jsonify(sysconfig.preferences(get_db()))


# 부분 수정. 본문: {"theme": "dark", "list_columns": {"user_account": false}}
@bp.put('/preferences')
def preferences_put():
    return jsonify(sysconfig.save_preferences(get_db(), body()))


# ───────────── 시스템 ─────────────

@system_bp.get('/status')
def status():
    return jsonify(sysconfig.status(get_db()))


@system_bp.get('/storage')
def storage():
    return jsonify(sysconfig.storage(get_db()))


# 관리자 작업 이력 (No 234–236, '관리자 설정 변경 이력' 은 menu=시스템 설정). from/to 필수 (로그 조회와 같은 기간 규칙)
@system_bp.get('/audit-log')
def audit_log():
    conn, a = get_db(), request.args
    require_admin(conn)   # 기간 검증 전에 권한부터 (fail-closed)
    start, end, _ = period(conn, a)
    page, size = page_args()
    limit_time(conn)
    return jsonify(sysconfig.audit_log(conn, start, end, a.get('actor') or None, a.get('menu') or None, page, size))


@system_bp.get('/login-history')
def login_history():
    conn, a = get_db(), request.args
    require_admin(conn)
    start, end, _ = period(conn, a)
    page, size = page_args()
    limit_time(conn)
    return jsonify(sysconfig.login_history(conn, start, end, a.get('login_id') or None, a.get('result') or None,
                                           page, size))


# ───────────── CLI ─────────────
#   flask --app run purge --dry-run    # 지울 파티션 · 행 수만 확인
#   flask --app run purge              # 지금 정리 (하루 한 번 자동 실행과 같은 잠금)

def register_cli(app):
    @app.cli.command('purge')
    @click.option('--dry-run', is_flag=True, help='지우지 않고 대상만 보여 준다')
    def purge(dry_run):
        """로그 보관 기간(log.retention_days) 이 지난 월 파티션 · 집계 행 정리."""
        result = retention.run(get_db(), dry_run=dry_run)
        if result.get('skipped'):
            raise click.ClickException('다른 프로세스가 정리 중입니다.')
        click.echo(json.dumps(result, ensure_ascii=False, indent=2))

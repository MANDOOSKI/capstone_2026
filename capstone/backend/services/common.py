"""공통: 오류 응답, 위험 등급, 시간대, 현재 사용자(인증 테이블 연계), 관리자 작업 이력."""
import hashlib
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import psycopg
from flask import current_app, g, has_app_context, has_request_context, jsonify, request
from werkzeug.exceptions import HTTPException

from database.db import jsonb

KST = ZoneInfo('Asia/Seoul')

# 위험 등급. 높은 순서 (화면 선택 목록 순서와 같다)
SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # INFO=0 … CRITICAL=4


def max_severity(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return a if _RANK[a] >= _RANK[b] else b


class ApiError(Exception):
    """API 오류. 응답은 {"error": "..."} 형식 (화면은 error 를 그대로 표시)."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message

    @classmethod
    def not_found(cls, what):
        return cls(404, f'{what}을(를) 찾을 수 없습니다.')

    @classmethod
    def bad_request(cls, message):
        return cls(400, message)


def register_error_handlers(bp):
    bp.register_error_handler(ApiError, _handle_api_error)
    bp.register_error_handler(Exception, _handle_unexpected)


def _rollback():
    # 처리된 예외는 teardown 에 exc=None 으로 전달돼 COMMIT 되므로, 여기서 먼저 되돌린다
    db = g.get('db')
    if db is not None:
        db.rollback()


def _handle_api_error(e):
    _rollback()
    return jsonify(error=e.message), e.status


def _handle_unexpected(e):
    _rollback()
    if isinstance(e, HTTPException):
        return jsonify(error=e.description or e.name), e.code
    if isinstance(e, psycopg.OperationalError):
        current_app.logger.error('DB 연결 실패: %s', e)
        return jsonify(error='데이터베이스에 연결할 수 없습니다.'), 503
    current_app.logger.exception('API 처리 중 오류')
    return jsonify(error='서버 오류가 발생했습니다.'), 500


def now_utc():
    return datetime.now(timezone.utc)


def blank_to_none(s):
    if s is None:
        return None
    s = str(s).strip()
    return s or None


def truncate(s, n):
    return s if s is None or len(s) <= n else s[:n]


def iso(t):
    """UTC ISO-8601 문자열 (예: 2026-11-10T07:41:43.123Z)."""
    if t is None:
        return None
    return t.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


# ───────────── 현재 사용자 (TB_01 admin_user · TB_02 admin_session 연계) ─────────────
# 로그인(WBS 3.2)이 g.user_id 를 넣어 주면 그 값을 쓰고, 없으면 세션 쿠키로 admin_session 을 조회한다.
# 로그인 전(쿠키 없음 · 만료 · 로그아웃)이면 None → created_by · actor_id 등에 NULL 기록.

def current_user(conn):
    """{'user_id', 'role'} 또는 None."""
    if not has_request_context():
        return None
    if 'auth_user' in g:
        return g.auth_user
    user = None
    if g.get('user_id') is not None:
        user = conn.execute('SELECT user_id, role FROM admin_user WHERE user_id = %s AND is_active',
                            (g.user_id,)).fetchone()
    else:
        token = request.cookies.get(current_app.config['SESSION_TOKEN_COOKIE'])
        if token:
            user = conn.execute(
                """
                SELECT u.user_id, u.role
                  FROM admin_session s JOIN admin_user u ON u.user_id = s.user_id
                 WHERE s.token_hash = %s AND s.revoked_at IS NULL AND s.expires_at > now() AND u.is_active
                """, (hashlib.sha256(token.encode('utf-8')).hexdigest(),)).fetchone()
    g.auth_user = user
    return user


def config_value(key):
    """앱 설정값(config.Config). 앱 컨텍스트 밖(테스트 픽스처 · 백그라운드 스레드)에서는 Config 클래스 값."""
    if has_app_context():
        return current_app.config[key]
    from config import Config
    return getattr(Config, key)


def current_user_id(conn):
    user = current_user(conn)
    return None if user is None else user['user_id']


def require_writable(conn):
    """VIEWER(조회 전용) 역할은 등록 · 수정 · 처리 불가 (코드 정의: admin_user.role). 사용자 불명이면 거부."""
    user = current_user(conn)
    if user is None:
        raise ApiError(401, '로그인이 필요합니다.')
    if user['role'] == 'VIEWER':
        raise ApiError(403, '조회 전용 계정은 변경할 수 없습니다.')


def require_admin(conn):
    """설정 변경(수집 대상 · 시스템 설정 등)은 ADMIN 만 (Q15). ADMIN 이 아니거나 사용자 불명이면 거부 (fail-closed)."""
    user = current_user(conn)
    if user is None:
        raise ApiError(401, '로그인이 필요합니다.')
    if user['role'] != 'ADMIN':
        raise ApiError(403, '관리자(ADMIN)만 변경할 수 있습니다.')


def client_ip():
    """요청 IP (admin_audit_log.client_ip). 요청 밖(탐지 스레드)에서는 None."""
    return request.remote_addr if has_request_context() else None


# ───────────── 관리자 작업 이력 (TB_04, INSERT 전용) ─────────────
# admin_audit_log.summary DDL 컬럼 길이와 같아야 함. 테스트가 검증
AUDIT_SUMMARY_MAX_LENGTH = 500
AUDIT_CREATE = 'CREATE'
AUDIT_UPDATE = 'UPDATE'
AUDIT_DELETE = 'DELETE'


def audit(conn, menu, action, target_table, target_id, before, after, summary, selflog=True):
    """호출한 쪽 트랜잭션 안에서 기록된다. 업무 변경이 롤백되면 이력도 함께 롤백.

    selflog: SIEM 자체 기록(event=admin_action)도 남길지. 커밋된 뒤에만 전송된다 (services.selflog).
    """
    conn.execute(
        """
        INSERT INTO admin_audit_log (user_id, menu, action, target_table, target_id,
                                     before_value, after_value, summary, client_ip)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::inet)
        """,
        (current_user_id(conn), menu, action, target_table,
         None if target_id is None else str(target_id),
         jsonb(_json_safe(before)), jsonb(_json_safe(after)),
         truncate(summary, AUDIT_SUMMARY_MAX_LENGTH), client_ip()),
    )
    if selflog:
        from services import selflog as _selflog   # selflog 가 이 모듈을 import 하므로 지연 import
        user = current_user(conn)
        _selflog.record(conn, 'admin_action', user=user and user.get('login_id'), src_ip=client_ip(),
                        role=user and user.get('role'), action=action, menu=menu,
                        target=target_table if target_id is None else f'{target_table}:{target_id}',
                        summary=truncate(summary, AUDIT_SUMMARY_MAX_LENGTH))


def _json_safe(value):
    """datetime 등을 JSONB 에 넣을 수 있는 값으로 바꾼다."""
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    if isinstance(value, datetime):
        return iso(value)
    return value

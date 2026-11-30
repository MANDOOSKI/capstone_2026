"""공통: 오류 응답, 위험 등급, 시간대, 현재 사용자(인증 테이블 연계), 관리자 작업 이력."""
import hashlib
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import regex as _regex   # Q19 a: 관리자 정규식 실행 시간 제한 (requirements.txt)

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


# ───────────── 원문 · 민감 필드 공개 범위 (Q15 a · 보안점검 D2) ─────────────
# 영역5 보강: routes/logs.py 에서 옮김. 위협 상세(services/threats.py)도 같은 판정을 쓴다.

def can_see_raw(conn):
    """원문(raw_message · normalized_json) 열람 가능 여부. ADMIN · ANALYST 만, 그 밖은 숨김(fail-closed).

    원문에는 아이디 칸에 잘못 친 비밀번호(Invalid user <비밀번호>)나 URL 토큰이 들어 있을 수 있다.
    """
    user = current_user(conn)
    return user is not None and user['role'] in ('ADMIN', 'ANALYST')


# 원문을 볼 수 없는 역할에게 보여 줄 extra 키.
# extra 에는 원문 조각(URL path 의 토큰, sudo COMMAND 인자, siren summary 등)이 들어가므로
# 원문 내용이 아닌 메타데이터(프로그램 · 반복 · 시계 차이 · 감사 분류)만 허용한다. 새 키는 기본으로 숨겨진다.
VIEWER_EXTRA_KEYS = frozenset({'program', 'pid', 'repeat', 'repeat_index', 'repeat_truncated',
                               'time_skew_sec', 'claimed_time', 'action', 'menu', 'reason'})
# 로그인 실패 계열의 user_account 는 사용자가 아이디 칸에 잘못 친 비밀번호일 수 있어 숨긴다 (성공 로그인은 실제 계정)
MASK_USER_EVENT_TYPES = frozenset({'ssh_invalid_user', 'ssh_auth_failed', 'pam_auth_failure',
                                   'siren_login_failed', 'siren_account_locked'})


def mask_event_fields(row):
    """원문을 볼 수 없는 역할용: extra 는 허용 키만(extra_masked), 로그인 실패 계열 계정은 숨김(user_masked).

    row 는 event_type_code · user_account · (선택) extra 를 가진 dict. 바꾼 사본을 돌려준다.
    """
    out = dict(row)
    extra = row.get('extra')
    if isinstance(extra, dict):
        kept = {k: v for k, v in extra.items() if k in VIEWER_EXTRA_KEYS}
        if len(kept) != len(extra):
            out |= {'extra': kept or None, 'extra_masked': True}
    elif extra is not None:
        out |= {'extra': None, 'extra_masked': True}
    if row.get('event_type_code') in MASK_USER_EVENT_TYPES and row.get('user_account') is not None:
        out |= {'user_account': None, 'user_masked': True}
    return out


def client_ip():
    """요청 IP (admin_audit_log.client_ip). 요청 밖(탐지 스레드)에서는 None."""
    return request.remote_addr if has_request_context() else None


# ───────────── 관리자 작업 이력 (TB_04, INSERT 전용) ─────────────
# admin_audit_log.summary DDL 컬럼 길이와 같아야 함. 테스트가 검증
AUDIT_SUMMARY_MAX_LENGTH = 500
AUDIT_CREATE = 'CREATE'
AUDIT_UPDATE = 'UPDATE'
AUDIT_DELETE = 'DELETE'


def audit(conn, menu, action, target_table, target_id, before, after, summary, selflog=True, actor_id=None):
    """호출한 쪽 트랜잭션 안에서 기록된다. 업무 변경이 롤백되면 이력도 함께 롤백.

    selflog: SIEM 자체 기록(event=admin_action)도 남길지. 커밋된 뒤에만 전송된다 (services.selflog).
    actor_id: 요청 밖에서 사람 대신 기록할 때의 작업자 (예: 예약된 설정 적용 = 예약한 관리자). 없으면 현재 사용자.
    """
    conn.execute(
        """
        INSERT INTO admin_audit_log (user_id, menu, action, target_table, target_id,
                                     before_value, after_value, summary, client_ip)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::inet)
        """,
        (actor_id if actor_id is not None else current_user_id(conn), menu, action, target_table,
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


# ───────────── 관리자 정규식 (탐지 규칙 · 파싱 규칙) ─────────────
REGEX_ERRORS = (re.error, _regex.error)


def admin_regex(pattern):
    """관리자가 넣은 정규식 컴파일 (regex 모듈: re 와 같은 문법 + 실행 시간 제한)."""
    return _regex.compile(pattern)


def timed(fn, text, timeout):
    """admin_regex 패턴의 match · search · fullmatch 호출. timeout(초)을 넘으면 TimeoutError.
    timeout 이 0 · None 이면 제한 없이 호출한다."""
    return fn(text, timeout=timeout) if timeout else fn(text)


# ───────────── 프로세스 안 동시 실행 상한 (대시보드 · 보고서) ─────────────

class ConcurrencyLimit:
    """AUTH_MAX_CONCURRENT 와 같은 방식이고 상한은 호출마다 받는다 (설정 변경이 바로 반영). 넘치면 ApiError(429)."""

    def __init__(self, message):
        self.message = message
        self._n = 0
        self._lock = threading.Lock()

    @contextmanager
    def slot(self, limit):
        with self._lock:
            if self._n >= limit:
                raise ApiError(429, self.message)
            self._n += 1
        try:
            yield
        finally:
            with self._lock:
                self._n -= 1

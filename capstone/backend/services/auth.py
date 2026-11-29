"""1. 로그인 및 인증 관리 (기능정의서 No 1–24 · TB_01 admin_user, TB_02 admin_session,
TB_03 login_history, TB_04 admin_audit_log, TB_25 system_setting).

설계 결정 (영역 1 인터뷰 Q1–Q8)
- 해시: Argon2id, 기본값 OWASP 최소 권장치 m=19MiB · t=2 · p=1 (.env ARGON2_*). 로그인 성공 시 파라미터가 바뀌었으면 재해시.
- 세션: 쿠키 토큰 원문은 저장하지 않고 SHA-256 만 저장. 유휴 만료(슬라이딩) + 절대 만료.
  expires_at = least(마지막 활동 + idle, 로그인 시각 + absolute). 백그라운드 요청은 활동으로 치지 않음.
- 잠금: 계정별 연속 실패 N회 → M분 잠금 (잠금 시 실패 횟수 0으로). 잠금 중 시도는 거절하되 연장 안 함.
  없는 ID · 잠긴 계정도 더미 해시를 검증해 응답 시간을 맞춘다.

로그인 실패 기록(실패 횟수 · login_history)은 실패 응답과 함께 커밋돼야 하므로
이 모듈의 함수는 ApiError(롤백됨)를 던지지 않고 (HTTP 상태, 응답 본문, 새 토큰)을 돌려준다.
"""
import hashlib
import math
import re
import secrets
import string
import threading
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from services import selflog, settings
from services.common import audit, config_value, iso, now_utc, truncate

MENU = '인증 관리'
GENERIC_FAIL = '아이디 또는 비밀번호가 올바르지 않습니다.'
BAD_INPUT = '입력값을 확인하세요.'
# DDL 컬럼 길이(admin_user.login_id, login_history.input_login_id / admin_session.user_agent)와 같아야 함. 테스트가 검증
LOGIN_ID_MAX_LENGTH = 50
USER_AGENT_MAX_LENGTH = 500
# 비밀번호 최대 길이는 system_setting auth.password_max_length (긴 입력으로 해시 연산을 부풀리는 공격 방지)

# (PasswordHasher, 더미 해시). ARGON2_* 설정을 읽어야 하므로 처음 쓸 때 만든다.
# 더미 해시도 같은 파라미터로 만들어야 없는 ID 의 응답 시간이 실제 계정과 같다.
_hasher = None
_hasher_lock = threading.Lock()


def _argon2():
    global _hasher
    if _hasher is None:
        with _hasher_lock:
            if _hasher is None:
                ph = PasswordHasher(time_cost=config_value('ARGON2_TIME_COST'),
                                    memory_cost=config_value('ARGON2_MEMORY_KIB'),
                                    parallelism=config_value('ARGON2_PARALLELISM'))
                _hasher = (ph, ph.hash(secrets.token_urlsafe(16)))
    return _hasher


def _max_len(conn):
    return int(settings.get(conn, 'auth.password_max_length'))


# ───────────── 비밀번호 (No 18–24) ─────────────

def hash_password(password):
    return _argon2()[0].hash(password)


def verify_password(stored_hash, password):
    try:
        return _argon2()[0].verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problems(conn, password, login_id, current=None):
    """정책 위반 사유 목록 (빈 목록이면 통과). No 19 + 설계 결정 Q8."""
    min_len = int(settings.get(conn, 'auth.password_min_length'))
    problems = []
    if not isinstance(password, str):
        return ['비밀번호를 입력하세요.']
    if len(password) < min_len:
        problems.append(f'{min_len}자 이상이어야 합니다.')
    max_len = _max_len(conn)
    if len(password) > max_len:
        problems.append(f'{max_len}자 이하여야 합니다.')
    if not re.search(r'[A-Za-z]', password):
        problems.append('영문을 포함해야 합니다.')
    if not re.search(r'[0-9]', password):
        problems.append('숫자를 포함해야 합니다.')
    if not any(ch in string.punctuation for ch in password):
        problems.append('특수문자를 포함해야 합니다.')
    if login_id and login_id.lower() in password.lower():
        problems.append('아이디를 포함할 수 없습니다.')
    if current is not None and password == current:
        problems.append('현재 비밀번호와 달라야 합니다.')
    return problems


# ───────────── 정책 값 (화면 안내 문구용) ─────────────

def policy(conn):
    g = lambda k: int(settings.get(conn, k))  # noqa: E731
    return {
        'session_idle_min': g('auth.session_idle_min'),
        'session_absolute_hours': g('auth.session_absolute_hours'),
        'lock_fail_count': g('auth.lock_fail_count'),
        'lock_minutes': g('auth.lock_minutes'),
        'password_min_length': g('auth.password_min_length'),
        'password_max_length': g('auth.password_max_length'),
        'ui_session_refresh_sec': g('ui.session_refresh_sec'),
        'ui_alert_poll_sec': g('ui.alert_poll_sec'),
        'ui_notice_redirect_ms': g('ui.notice_redirect_ms'),
    }


# ───────────── 세션 (No 11, 14, 16 · TB_02) ─────────────

def token_hash(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def _expiry_sql():
    # %(idle)s 분 · %(abs)s 시간. created_at 은 로그인 시각
    return ("least(now() + make_interval(mins => %(idle)s), "
            "created_at + make_interval(hours => %(abs)s))")


def _limits(conn):
    return {'idle': int(settings.get(conn, 'auth.session_idle_min')),
            'abs': int(settings.get(conn, 'auth.session_absolute_hours'))}


def create_session(conn, user_id, ip, user_agent, created_at=None):
    """새 세션 발급. 토큰 원문을 돌려준다 (DB 에는 해시만). created_at 을 넘기면 절대 만료 기준을 이어 간다."""
    token = secrets.token_urlsafe(32)
    conn.execute(
        f"""
        WITH s AS (SELECT coalesce(%(created_at)s::timestamptz, now()) AS created_at)
        INSERT INTO admin_session (token_hash, user_id, client_ip, user_agent,
                                   created_at, last_activity_at, expires_at)
        SELECT %(hash)s, %(user_id)s, %(ip)s::inet, %(ua)s, created_at, now(), {_expiry_sql()}
          FROM s
        """,
        {'created_at': created_at, 'hash': token_hash(token), 'user_id': user_id, 'ip': ip,
         'ua': truncate(user_agent, USER_AGENT_MAX_LENGTH), **_limits(conn)})
    return token


def authenticate(conn, token, ip, background=False):
    """쿠키 토큰 → 사용자 dict 또는 None. 만료됐으면 그 자리에서 폐기하고 EXPIRED 기록.

    background=True(자동 폴링)면 유효성만 보고 활동 시각은 갱신하지 않는다.
    """
    if not token:
        return None
    row = conn.execute(
        """
        SELECT s.session_id, s.user_id, s.created_at, s.expires_at,
               (s.expires_at <= now() OR s.created_at + make_interval(hours => %(abs)s) <= now()) AS expired,
               u.login_id, u.display_name, u.role, u.is_active
          FROM admin_session s JOIN admin_user u ON u.user_id = s.user_id
         WHERE s.token_hash = %(hash)s AND s.revoked_at IS NULL
        """, {'hash': token_hash(token), **_limits(conn)}).fetchone()
    if row is None:
        return None
    if row['expired'] or not row['is_active']:
        # 동시에 들어온 요청 중 하나만 기록되도록 revoked_at IS NULL 조건으로 갱신
        # 만료 시각도 절대 만료 상한으로 맞춰 둔다 (실제로 만료된 시각이 남도록)
        revoked = conn.execute(
            'UPDATE admin_session SET revoked_at = now(), '
            'expires_at = least(expires_at, created_at + make_interval(hours => %(abs)s)) '
            'WHERE session_id = %(sid)s AND revoked_at IS NULL RETURNING session_id',
            {'sid': row['session_id'], **_limits(conn)}).fetchone()
        if revoked and row['expired']:
            _history(conn, row['user_id'], row['login_id'], ip, 'EXPIRED', None)
        return None
    expires_at = row['expires_at']
    if not background:
        expires_at = conn.execute(
            f'UPDATE admin_session SET last_activity_at = now(), expires_at = {_expiry_sql()} '
            'WHERE session_id = %(sid)s RETURNING expires_at',
            {'sid': row['session_id'], **_limits(conn)}).fetchone()['expires_at']
    return {'user_id': row['user_id'], 'role': row['role'], 'login_id': row['login_id'],
            'display_name': row['display_name'], 'session_id': row['session_id'],
            'session_created_at': row['created_at'], 'expires_at': expires_at}


def me(user):
    return {'user_id': user['user_id'], 'login_id': user['login_id'],
            'display_name': user['display_name'], 'role': user['role'],
            'expires_at': iso(user['expires_at']), 'server_time': iso(now_utc())}


def revoke_token(conn, token):
    """토큰이 가리키는 세션 폐기. 폐기한 세션의 (user_id, login_id) 또는 None."""
    if not token:
        return None
    return conn.execute(
        """
        UPDATE admin_session s SET revoked_at = now()
          FROM admin_user u
         WHERE u.user_id = s.user_id AND s.token_hash = %s AND s.revoked_at IS NULL
        RETURNING s.user_id, u.login_id
        """, (token_hash(token),)).fetchone()


def logout(conn, token, ip):
    """No 11. 서버 측 세션 즉시 무효화. 이미 없거나 만료된 세션이면 아무것도 안 한다."""
    row = revoke_token(conn, token)
    if row:
        _history(conn, row['user_id'], row['login_id'], ip, 'LOGOUT', None)


# ───────────── 로그인 (No 4–8) ─────────────

def login(conn, login_id, password, ip, user_agent, old_token=None):
    """(status, body, token). token 은 성공 시에만."""
    login_id = login_id if isinstance(login_id, str) else ''
    password = password if isinstance(password, str) else ''
    # 형식 오류(PostgreSQL 이 거부하는 NUL · 컬럼 길이 초과)는 DB 작업 · 시도 기록 없이 거절
    if '\x00' in login_id or '\x00' in password or len(login_id) > LOGIN_ID_MAX_LENGTH:
        return 400, {'error': BAD_INPUT}, None
    # 같은 아이디(없는 아이디 포함)로 동시에 들어온 시도를 직렬화 — 행 잠금 유무로 응답 시간이 갈리지 않게
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))', (login_id,))
    user = conn.execute(
        """
        SELECT user_id, login_id, display_name, role, password_hash, is_active, failed_login_count,
               locked_until, coalesce(locked_until > now(), FALSE) AS locked
          FROM admin_user WHERE login_id = %s
           FOR UPDATE
        """, (login_id,)).fetchone()

    # 해시 입력은 항상 최대 길이로 잘라 넘긴다 (긴 입력으로 응답 시간이 달라지지 않게)
    max_len = _max_len(conn)
    pw = password[:max_len]
    if user is None or not user['is_active']:
        # 없는 ID · 비활성 계정도 실제 계정과 같은 실패 횟수 · 잠금을 흉내 낸다 (계정 존재 여부 노출 방지)
        uid, reason = user and user['user_id'], 'NO_USER' if user is None else 'INACTIVE'
        verify_password(_argon2()[1], pw)
        locked_until = _ghost_locked(login_id)
        if locked_until:
            _history(conn, uid, login_id, ip, 'LOCKED', reason)
            return 423, _locked_body(locked_until), None
        _history(conn, uid, login_id, ip, 'FAIL', reason)
        locked_until = _ghost_fail(conn, login_id)
        if locked_until:
            _record_locked(conn, login_id, ip)
            return 423, _locked_body(locked_until), None   # 계정이 없으므로 LOCK 감사로그는 없음
        return 401, {'error': GENERIC_FAIL}, None

    if user['locked']:
        verify_password(_argon2()[1], pw)
        _history(conn, user['user_id'], login_id, ip, 'LOCKED', 'LOCKED')
        return 423, _locked_body(user['locked_until']), None

    ok = verify_password(user['password_hash'], pw) and len(password) <= max_len
    if not ok:
        return _login_failed(conn, user, ip)

    new_hash = hash_password(password) if _argon2()[0].check_needs_rehash(user['password_hash']) else None
    conn.execute(
        """
        UPDATE admin_user
           SET failed_login_count = 0, locked_until = NULL, last_login_at = now(),
               password_hash = coalesce(%s, password_hash), updated_at = now()
         WHERE user_id = %s
        """, (new_hash, user['user_id']))
    revoke_token(conn, old_token)   # 세션 고정 방지: 들고 온 이전 세션은 폐기
    token = create_session(conn, user['user_id'], ip, user_agent)
    _history(conn, user['user_id'], login_id, ip, 'SUCCESS', None, role=user['role'])
    session = authenticate(conn, token, ip, background=True)
    return 200, me(session), token


def _login_failed(conn, user, ip):
    limit = int(settings.get(conn, 'auth.lock_fail_count'))
    count = user['failed_login_count'] + 1
    _history(conn, user['user_id'], user['login_id'], ip, 'FAIL', 'BAD_PASSWORD')
    if count < limit:
        conn.execute('UPDATE admin_user SET failed_login_count = %s, updated_at = now() WHERE user_id = %s',
                     (count, user['user_id']))
        return 401, {'error': GENERIC_FAIL}, None

    minutes = int(settings.get(conn, 'auth.lock_minutes'))
    locked_until = conn.execute(
        """
        UPDATE admin_user SET failed_login_count = 0,
               locked_until = now() + make_interval(mins => %s), updated_at = now()
         WHERE user_id = %s RETURNING locked_until
        """, (minutes, user['user_id'])).fetchone()['locked_until']
    # 시스템 자동 작업 → 작업자 NULL (로그인 요청에서는 g.auth_user 가 None 으로 설정돼 있다)
    # 자체 기록은 admin_action 대신 account_locked 만 남긴다 (가짜 잠금과 구분되지 않게)
    audit(conn, MENU, 'LOCK', 'admin_user', user['user_id'], None,
          {'locked_until': locked_until, 'failed_count': count},
          f"로그인 {count}회 연속 실패로 '{user['login_id']}' 계정 {minutes}분 로그인 제한", selflog=False)
    _record_locked(conn, user['login_id'], ip)
    return 423, _locked_body(locked_until), None


# 없는 ID · 비활성 계정의 가짜 실패 횟수 · 잠금 {login_id: {'count', 'locked_until'}}
# ponytail: 프로세스 메모리 보관 — 재시작하면 초기화되고 다중 프로세스면 따로 센다. 필요하면 DB 테이블로.
_ghost = {}
_ghost_lock = threading.Lock()


def _ghost_locked(login_id):
    with _ghost_lock:
        e = _ghost.get(login_id)
        if e and e['locked_until'] and e['locked_until'] > now_utc():
            return e['locked_until']
        return None


def _ghost_fail(conn, login_id):
    """실패 1회 반영. 기준 횟수에 닿으면 잠금 해제 시각, 아니면 None (_login_failed 와 같은 규칙)."""
    limit = int(settings.get(conn, 'auth.lock_fail_count'))
    minutes = int(settings.get(conn, 'auth.lock_minutes'))
    ghost_max = config_value('AUTH_GHOST_MAX')
    now = now_utc()
    with _ghost_lock:
        e = _ghost.setdefault(login_id, {'count': 0, 'locked_until': None})
        e['count'] += 1
        locked_until = None
        if e['count'] >= limit:
            e['count'] = 0
            e['locked_until'] = locked_until = now + timedelta(minutes=minutes)
        if len(_ghost) > ghost_max:
            # 잠금이 끝난 항목부터, 그래도 넘치면 오래된(먼저 들어온) 항목부터
            for k in [k for k, v in _ghost.items() if v['locked_until'] and v['locked_until'] <= now]:
                del _ghost[k]
            while len(_ghost) > ghost_max:
                del _ghost[next(iter(_ghost))]
        return locked_until


def _locked_body(locked_until):
    remain = max(1, math.ceil((locked_until - now_utc()).total_seconds() / 60))
    return {'error': f'로그인이 제한되었습니다. {remain}분 후 다시 시도하세요.',
            'locked_until': iso(locked_until)}


def _history(conn, user_id, login_id, ip, result, fail_reason, role=None):
    conn.execute(
        """
        INSERT INTO login_history (user_id, input_login_id, client_ip, result, fail_reason)
        VALUES (%s, %s, %s::inet, %s, %s)
        """, (user_id, truncate(login_id, LOGIN_ID_MAX_LENGTH), ip, result, fail_reason))
    # SIEM 자체 기록 (Q6). 잠금 중 시도는 계정 유무와 관계없이 reason=LOCKED (존재 여부 노출 방지)
    login_id = truncate(login_id, LOGIN_ID_MAX_LENGTH)
    if result == 'SUCCESS':
        selflog.record(conn, 'login_success', user=login_id, src_ip=ip, role=role)
    elif result in ('FAIL', 'LOCKED'):
        selflog.record(conn, 'login_failed', selflog.WARNING, user=login_id, src_ip=ip,
                       reason='LOCKED' if result == 'LOCKED' else fail_reason)
    elif result == 'LOGOUT':
        selflog.record(conn, 'logout', user=login_id, src_ip=ip, reason=fail_reason)


def _record_locked(conn, login_id, ip):
    """잠금 발생. 실제 계정 · 가짜 잠금(없는 ID · 비활성)이 같은 형식이어야 한다."""
    selflog.record(conn, 'account_locked', selflog.WARNING, user=truncate(login_id, LOGIN_ID_MAX_LENGTH), src_ip=ip)


# ───────────── 비밀번호 변경 (No 20–22) ─────────────

# 세션별 현재 비밀번호 오입력 횟수. 기준 횟수(auth.lock_fail_count)에 닿으면 그 세션을 끊는다.
# ponytail: 프로세스 메모리 보관 — 재시작하면 초기화되고 다중 프로세스면 따로 센다. 필요하면 admin_session 컬럼으로.
_pw_fail = {}
_pw_fail_lock = threading.Lock()


def change_password(conn, user, current, new, confirm, ip, user_agent):
    """(status, body, token). 성공하면 본인의 모든 세션을 끊고 현재 세션만 새 토큰으로 이어 간다."""
    if any(isinstance(v, str) and '\x00' in v for v in (current, new, confirm)):
        return 400, {'error': BAD_INPUT}, None
    sid = user['session_id']
    row = conn.execute('SELECT login_id, password_hash FROM admin_user WHERE user_id = %s FOR UPDATE',
                       (user['user_id'],)).fetchone()
    current = current if isinstance(current, str) else ''
    max_len = _max_len(conn)
    if not (verify_password(row['password_hash'], current[:max_len]) and len(current) <= max_len):
        limit = int(settings.get(conn, 'auth.lock_fail_count'))
        with _pw_fail_lock:
            n = _pw_fail.get(sid, 0) + 1
            _pw_fail[sid] = n
            if n >= limit:
                _pw_fail.pop(sid, None)
        if n < limit:
            return 400, {'error': '현재 비밀번호가 올바르지 않습니다.'}, None
        conn.execute('UPDATE admin_session SET revoked_at = now() WHERE session_id = %s', (sid,))
        _history(conn, user['user_id'], row['login_id'], ip, 'LOGOUT', 'PASSWORD_CHECK_FAILED')
        return 401, {'error': f'현재 비밀번호를 {limit}회 잘못 입력해 로그아웃되었습니다.'}, None

    if not isinstance(new, str) or new != confirm:
        return 400, {'error': '새 비밀번호 확인이 일치하지 않습니다.'}, None
    problems = password_problems(conn, new, row['login_id'], current=current)
    if problems:
        return 400, {'error': ' '.join(problems), 'problems': problems}, None

    conn.execute(
        'UPDATE admin_user SET password_hash = %s, password_changed_at = now(), updated_at = now() '
        'WHERE user_id = %s', (hash_password(new), user['user_id']))
    conn.execute('UPDATE admin_session SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL',
                 (user['user_id'],))
    token = create_session(conn, user['user_id'], ip, user_agent, created_at=user['session_created_at'])
    audit(conn, MENU, 'PASSWORD_CHANGE', 'admin_user', user['user_id'], None, None,
          f"'{row['login_id']}' 비밀번호 변경")
    with _pw_fail_lock:
        _pw_fail.pop(sid, None)
    return 200, {'message': '비밀번호가 변경되었습니다.'}, token


# ───────────── 계정 (CLI 전용 · 설계 결정 Q3) ─────────────

def create_user(conn, login_id, display_name, role, password):
    problems = password_problems(conn, password, login_id)
    if problems:
        raise ValueError(' '.join(problems))
    return conn.execute(
        'INSERT INTO admin_user (login_id, password_hash, display_name, role) VALUES (%s, %s, %s, %s) '
        'RETURNING user_id', (login_id, hash_password(password), display_name, role)).fetchone()['user_id']


def unlock_user(conn, login_id):
    return conn.execute(
        'UPDATE admin_user SET locked_until = NULL, failed_login_count = 0, updated_at = now() '
        'WHERE login_id = %s RETURNING user_id', (login_id,)).fetchone()

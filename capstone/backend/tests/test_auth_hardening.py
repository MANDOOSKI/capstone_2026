import re
import statistics
import time
import uuid

import psycopg
import pytest
from flask import g

import run
from conftest import cookie, do_login, get_user, history, lock_n, pad, pw_max, setting
from database.db import connect
from services import auth, settings
from services.common import AUDIT_SUMMARY_MAX_LENGTH
from services.common import ApiError, require_writable

LOCKED_RE = re.compile(r'^로그인이 제한되었습니다\. \d+분 후 다시 시도하세요\.$')


@pytest.fixture(autouse=True)
def _ghost_clean():
    auth._ghost.clear()
    yield
    auth._ghost.clear()


def _login(client, login_id, pw):
    return client.post('/api/auth/login', json={'login_id': login_id, 'password': pw})


# 1. 절대 만료 첫 요청 -> test_auth.py::test_absolute_expiry_first_request_rejected 가 이미 다룸 (생략)

# ───────── 2. 긴 비밀번호 (M1) ─────────

def test_long_password_fails_and_counts(client, mk_user, db):  # M1
    u = mk_user()
    r = _login(client, u['login_id'], pad('Aa1!', pw_max() + 72))
    assert r.status_code == 401
    assert get_user(db, u['user_id'])['failed_login_count'] == 1


def test_prefix_128_correct_but_129_fails(app, mk_user, db):  # M1
    pw = pad('Aa1!', pw_max())  # 최대 길이
    assert len(pw) == pw_max()
    u = mk_user(password=pw)
    c = app.test_client()
    assert _login(c, u['login_id'], pw + 'x').status_code == 401
    assert _login(c, u['login_id'], pw + 'x' * (pw_max() + 372)).status_code == 401
    assert get_user(db, u['user_id'])['failed_login_count'] == 2
    assert _login(c, u['login_id'], pw).status_code == 200  # 정확히 최대 길이는 통과


def test_long_password_timing_report(client, mk_user):  # M1 (수치만 출력)
    u = mk_user()
    long_pw = pad('Aa1!', pw_max() + 172)

    def t(lid):
        s = time.perf_counter()
        _login(client, lid, long_pw)
        return time.perf_counter() - s
    t(u['login_id'])
    ghost = [t('nouser_' + uuid.uuid4().hex[:8]) for _ in range(5)]
    real = []
    for _ in range(lock_n() - 1):  # 잠금 직전까지만
        real.append(t(u['login_id']))
    print(f'\n[timing-long] 없는ID median={statistics.median(ghost)*1000:.1f}ms  '
          f'실제계정(긴PW) median={statistics.median(real)*1000:.1f}ms')


# ───────── 3. 가짜 잠금 (Q18) ─────────

def _five(client, lid):
    return [_login(client, lid, 'Bad-pass1!') for _ in range(lock_n())]


def test_ghost_lock_matches_real_account(client, mk_user, db):  # Q18
    u = mk_user()
    real = _five(client, u['login_id'])
    gid = 'nouser_' + uuid.uuid4().hex[:8]
    ghost = _five(client, gid)
    assert [r.status_code for r in real] == [r.status_code for r in ghost] == [401] * (lock_n() - 1) + [423]
    assert LOCKED_RE.match(real[-1].json['error']) and LOCKED_RE.match(ghost[-1].json['error'])
    assert set(real[-1].json) == set(ghost[-1].json)
    # 잠금 중 재시도 (맞는 PW 여도 실제 계정은 423)
    assert _login(client, gid, 'Bad-pass1!').status_code == 423
    h = history(db, login_id=gid)
    assert [x['result'] for x in h] == ['FAIL'] * lock_n() + ['LOCKED']
    assert all(x['fail_reason'] == 'NO_USER' and x['user_id'] is None for x in h)
    assert h[-1]['result'] == 'LOCKED'
    n = db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE action='LOCK' AND summary LIKE %s",
                   (f'%{gid}%',)).fetchone()['n']
    assert n == 0


def test_inactive_account_behaves_like_ghost(client, mk_user, db):  # Q18
    u = mk_user()
    db.execute('UPDATE admin_user SET is_active = false WHERE user_id = %s', (u['user_id'],))
    rs = _five(client, u['login_id'])
    assert [r.status_code for r in rs] == [401] * (lock_n() - 1) + [423]
    assert LOCKED_RE.match(rs[-1].json['error'])
    assert _login(client, u['login_id'], u['password']).status_code == 423
    h = history(db, u['user_id'])
    assert [x['result'] for x in h] == ['FAIL'] * lock_n() + ['LOCKED']
    assert all(x['fail_reason'] == 'INACTIVE' for x in h)
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE action='LOCK' AND target_id=%s",
                      (str(u['user_id']),)).fetchone()['n'] == 0
    assert get_user(db, u['user_id'])['locked_until'] is None


# ───────── 4. 동시 처리 상한 (Q19) ─────────

def test_hash_slots_exhausted_returns_429(app, client, mk_user, db):  # Q19
    import threading
    slots = app.extensions.setdefault('auth_hash_slots',
                                      threading.BoundedSemaphore(app.config['AUTH_MAX_CONCURRENT']))
    u = mk_user()
    held = 0
    try:
        while slots.acquire(blocking=False):
            held += 1
        assert held == app.config['AUTH_MAX_CONCURRENT']
        r = _login(client, u['login_id'], u['password'])
        assert r.status_code == 429
        assert history(db, login_id=u['login_id']) == []
        assert get_user(db, u['user_id'])['failed_login_count'] == 0
    finally:
        for _ in range(held):
            slots.release()
    assert _login(client, u['login_id'], u['password']).status_code == 200


# ───────── 5. VIEWER 의 수집 대상 쓰기 (M2) ─────────

def test_viewer_collect_target_writes_403(app, mk_user):  # M2
    c = app.test_client()
    do_login(c, mk_user('VIEWER'))
    body = {'name': 't-' + uuid.uuid4().hex[:8], 'ip_address': '192.0.2.10', 'log_type_code': 'AUTH',
            'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'}
    assert c.post('/api/collect-targets', json=body).status_code == 403
    assert c.put('/api/collect-targets/999999999', json=body).status_code == 403
    assert c.delete('/api/collect-targets/999999999').status_code == 403


# ───────── 6. require_writable fail-closed ─────────

def test_require_writable_fail_closed(app, db):
    with app.test_request_context('/api/x'):
        g.auth_user = None
        with pytest.raises(ApiError) as ei:
            require_writable(db)
        assert ei.value.status == 401


# ───────── 7. CLI 감사 ─────────

def test_cli_audit_create_and_unlock(app, db):  # No 24 / 감사
    lid = 'cli_' + uuid.uuid4().hex[:8]
    good = pad('Good-Pw1234!')
    r = app.test_cli_runner().invoke(
        args=['create-admin', lid, '--name', 'x', '--role', 'ADMIN', '--password', good])
    assert r.exit_code == 0, r.output
    uid = db.execute('SELECT user_id FROM admin_user WHERE login_id=%s', (lid,)).fetchone()['user_id']
    a = db.execute("SELECT * FROM admin_audit_log WHERE action='CREATE' AND target_table='admin_user' "
                   "AND target_id=%s", (str(uid),)).fetchall()
    assert len(a) == 1 and a[0]['user_id'] is None
    assert good not in str(a[0])
    r = app.test_cli_runner().invoke(args=['unlock-admin', lid])
    assert r.exit_code == 0, r.output
    a = db.execute("SELECT * FROM admin_audit_log WHERE action='UNLOCK' AND target_id=%s", (str(uid),)).fetchall()
    assert len(a) == 1 and a[0]['user_id'] is None


# ───────── 8. 보안 헤더 ─────────

@pytest.mark.parametrize('path', ['/api/health', '/api/auth/me', '/api/auth/policy'])
def test_security_headers(client, path):
    r = client.get(path)
    assert r.headers.get('X-Frame-Options') == 'DENY'
    assert r.headers.get('X-Content-Type-Options') == 'nosniff'


# ───────── 9. 본문 크기 ─────────

def test_body_too_large_413(app, client):
    r = client.post('/api/auth/login', json={'login_id': 'a', 'password': 'x' * (app.config['MAX_CONTENT_LENGTH'] + 10)})
    assert r.status_code == 413


# ───────── 10. NUL 문자 ─────────

def test_nul_in_login_id_returns_json(client, db):
    r = _login(client, 'a\u0000b', 'Bad-pass1!')
    print(f'\n[nul] status={r.status_code} mimetype={r.mimetype}')
    assert r.mimetype == 'application/json'
    r2 = _login(client, 'someone', 'Bad\u0000pass1!')
    assert r2.mimetype == 'application/json'


# ───────── 11. login_history 권한 회수 (L2) ─────────

def test_login_history_delete_revoked(db):  # L2
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        db.execute('DELETE FROM login_history WHERE false')
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        db.execute('UPDATE login_history SET result = result WHERE false')


# ───────── Q22 b: DDL 길이 = 앱 상수 ─────────

@pytest.mark.parametrize('table,column,const', [
    ('admin_user', 'login_id', auth.LOGIN_ID_MAX_LENGTH),
    ('login_history', 'input_login_id', auth.LOGIN_ID_MAX_LENGTH),
    ('admin_session', 'user_agent', auth.USER_AGENT_MAX_LENGTH),
    ('admin_audit_log', 'summary', AUDIT_SUMMARY_MAX_LENGTH),
])
def test_ddl_length_matches_constant(db, table, column, const):  # Q22 b
    n = db.execute('SELECT character_maximum_length AS n FROM information_schema.columns '
                   'WHERE table_name=%s AND column_name=%s', (table, column)).fetchone()['n']
    assert n == const


# ───────── 새 동작: 정책 응답 / 설정 연동 / syslog 기본 포트 ─────────

def test_policy_includes_settings(client):
    j = client.get('/api/auth/policy').json
    assert j['password_max_length'] == int(setting('auth.password_max_length'))
    assert j['ui_session_refresh_sec'] == int(setting('ui.session_refresh_sec'))
    assert j['ui_alert_poll_sec'] == int(setting('ui.alert_poll_sec'))
    assert j['ui_notice_redirect_ms'] == int(setting('ui.notice_redirect_ms'))


def test_password_max_length_follows_setting(app, db):
    old = db.execute("SELECT setting_value FROM system_setting WHERE setting_key='auth.password_max_length'"
                     ).fetchone()['setting_value']
    pw = 'Aa1!' + 'x' * 20   # 24자
    try:
        db.execute("UPDATE system_setting SET setting_value = '30'::jsonb WHERE setting_key='auth.password_max_length'")
        settings.clear_cache()
        c = connect(app.config)
        try:
            assert auth.password_problems(c, pw, 'someone') == []
            db.execute("UPDATE system_setting SET setting_value = '20'::jsonb WHERE setting_key='auth.password_max_length'")
            settings.clear_cache()
            probs = auth.password_problems(c, pw, 'someone')
            assert any('이하여야' in x for x in probs), probs
        finally:
            c.close()
    finally:
        db.execute("UPDATE system_setting SET setting_value = %s::jsonb WHERE setting_key='auth.password_max_length'",
                   (str(old),))
        settings.clear_cache()
    assert int(setting('auth.password_max_length')) == int(old)


def test_syslog_default_port(logged, db):
    client, _ = logged
    name = 't-' + uuid.uuid4().hex[:10]
    r = client.post('/api/collect-targets', json={
        'name': name, 'ip_address': '192.0.2.11', 'log_type_code': 'AUTH',
        'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'})
    assert r.status_code == 201, r.json
    assert r.json['syslog_port'] == int(setting('collect.syslog_default_port'))
    explicit = client.post('/api/collect-targets', json={
        'name': name + 'e', 'ip_address': '192.0.2.12', 'log_type_code': 'AUTH',
        'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP', 'syslog_port': 5514})
    assert explicit.status_code == 201 and explicit.json['syslog_port'] == 5514

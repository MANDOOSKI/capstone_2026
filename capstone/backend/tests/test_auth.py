import statistics
import time
import uuid

import pytest

import run
from conftest import (uniq_ip, cookie, do_login, get_user, history, lock_n, pad, pw_max, pw_min, session_row,
                      setting)
from services import auth

COOKIE = run.app.config['SESSION_TOKEN_COOKIE']
GENERIC = '아이디 또는 비밀번호가 올바르지 않습니다.'


def bad_logins(client, user, n, pw='Wrong-pw1!'):
    return [do_login(client, user, pw) for _ in range(n)]


# ───────── 로그인 성공 ─────────

def test_login_success(client, mk_user, db):  # No 4, 7
    u = mk_user()
    db.execute('UPDATE admin_user SET failed_login_count = 3 WHERE user_id = %s', (u['user_id'],))
    r = do_login(client, u)
    assert r.status_code == 200
    tok = cookie(client)
    assert tok
    me = client.get('/api/auth/me')
    assert me.status_code == 200 and me.json['login_id'] == u['login_id']
    s = session_row(db, tok)
    assert s is not None
    assert s['token_hash'] == auth.token_hash(tok) and s['token_hash'] != tok
    row = get_user(db, u['user_id'])
    assert row['last_login_at'] is not None
    assert row['failed_login_count'] == 0
    h = history(db, u['user_id'], result='SUCCESS')
    assert len(h) == 1 and h[0]['ip'] == '127.0.0.1'


def test_cookie_attributes(client, mk_user):  # Q7
    r = do_login(client, mk_user())
    sc = [h for h in r.headers.getlist('Set-Cookie') if h.startswith(COOKIE + '=')]
    assert len(sc) == 1
    low = sc[0].lower()
    assert 'httponly' in low and 'samesite=strict' in low and 'path=/' in low


def test_password_stored_argon2id_no_plaintext(client, mk_user, db):  # No 5, 24
    u = mk_user()
    do_login(client, u)
    do_login(client, u, 'Wrong-pw1!')
    row = get_user(db, u['user_id'])
    assert row['password_hash'].startswith('$argon2id$')
    assert u['password'] not in str(row)
    n = db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE (coalesce(summary,'')||coalesce(before_value::text,'')"
                   "||coalesce(after_value::text,'')) LIKE %s", (f"%{u['password']}%",)).fetchone()['n']
    assert n == 0
    assert db.execute('SELECT count(*) AS n FROM login_history WHERE input_login_id LIKE %s',
                      (f"%{u['password']}%",)).fetchone()['n'] == 0


# ───────── 로그인 실패 ─────────

def test_fail_responses_identical(client, mk_user, db):  # No 4, 7
    u = mk_user()
    ghost = {'login_id': 'nouser_' + uuid.uuid4().hex[:8], 'password': 'x'}
    r1 = do_login(client, u, 'Bad-pass1!')
    r2 = do_login(client, ghost, 'Bad-pass1!')
    assert r1.status_code == r2.status_code == 401
    assert r1.json == r2.json == {'error': GENERIC}
    h1 = history(db, u['user_id'], result='FAIL')
    assert len(h1) == 1 and h1[0]['fail_reason'] == 'BAD_PASSWORD' and h1[0]['ip'] == '127.0.0.1'
    h2 = history(db, login_id=ghost['login_id'])
    assert len(h2) == 1 and h2[0]['result'] == 'FAIL' and h2[0]['fail_reason'] == 'NO_USER'
    assert h2[0]['user_id'] is None and h2[0]['ip'] == '127.0.0.1'
    assert get_user(db, u['user_id'])['failed_login_count'] == 1


# ───────── 잠금 ─────────

def test_lock_after_five_failures(client, mk_user, db):  # No 8
    u = mk_user()
    rs = bad_logins(client, u, lock_n())
    assert [r.status_code for r in rs] == [401] * (lock_n() - 1) + [423]
    assert '제한' in rs[-1].json['error']
    row = get_user(db, u['user_id'])
    assert row['locked_until'] is not None
    a = db.execute("SELECT * FROM admin_audit_log WHERE action='LOCK' AND target_id=%s",
                   (str(u['user_id']),)).fetchall()
    assert len(a) == 1 and a[0]['user_id'] is None


def test_locked_blocks_correct_password_no_extend(client, mk_user, db):  # No 8
    u = mk_user()
    bad_logins(client, u, lock_n())
    before = get_user(db, u['user_id'])['locked_until']
    r = do_login(client, u)
    assert r.status_code == 423
    assert get_user(db, u['user_id'])['locked_until'] == before
    assert len(history(db, u['user_id'], result='LOCKED')) == 1
    assert cookie(client) is None


def test_lock_auto_release(client, mk_user, db):  # No 8
    u = mk_user()
    bad_logins(client, u, lock_n())
    db.execute("UPDATE admin_user SET locked_until = now() - interval '1 minute' WHERE user_id=%s", (u['user_id'],))
    assert do_login(client, u).status_code == 200


def test_unlock_cli(app, client, mk_user):  # No 8
    u = mk_user()
    bad_logins(client, u, lock_n())
    assert do_login(client, u).status_code == 423
    res = app.test_cli_runner().invoke(args=['unlock-admin', u['login_id']])
    assert res.exit_code == 0, res.output
    assert do_login(client, u).status_code == 200
    assert app.test_cli_runner().invoke(args=['unlock-admin', 'nobody_' + uuid.uuid4().hex]).exit_code != 0


def test_success_resets_fail_count(client, mk_user, db):  # No 7, 8
    u = mk_user()
    n = lock_n() - 1
    bad_logins(client, u, n)
    assert get_user(db, u['user_id'])['failed_login_count'] == n
    assert do_login(client, u).status_code == 200
    assert get_user(db, u['user_id'])['failed_login_count'] == 0
    bad_logins(client, u, n)  # 다시 n-1회는 잠기지 않음
    assert get_user(db, u['user_id'])['locked_until'] is None


# ───────── 로그아웃 ─────────

def test_logout(logged, db, app):  # No 11
    client, u = logged
    tok = cookie(client)
    r = client.post('/api/auth/logout', json={})
    assert r.status_code == 200
    assert cookie(client) is None
    assert session_row(db, tok)['revoked_at'] is not None
    assert len(history(db, u['user_id'], result='LOGOUT')) == 1
    old = app.test_client()
    old.set_cookie(COOKIE, tok)
    assert old.get('/api/auth/me').status_code == 401


# ───────── 세션 ─────────

PROTECTED = ['/api/alerts', '/api/rules', '/api/threats', '/api/collect-targets', '/api/codes/log-types']


@pytest.mark.parametrize('path', PROTECTED)
def test_protected_requires_login(client, path):  # No 14
    assert client.get(path).status_code == 401


@pytest.mark.parametrize('path', PROTECTED)
def test_protected_ok_when_logged(logged, path):  # No 14
    assert logged[0].get(path).status_code == 200


@pytest.mark.parametrize('path', ['/api/health', '/api/auth/policy'])
def test_public_endpoints(client, path):  # No 14
    assert client.get(path).status_code == 200


def test_policy_values(client):  # No 15-19
    j = client.get('/api/auth/policy').json
    assert j['lock_fail_count'] == int(setting('auth.lock_fail_count'))
    assert j['lock_minutes'] == int(setting('auth.lock_minutes'))
    assert j['session_idle_min'] == int(setting('auth.session_idle_min'))


def test_idle_expiry_and_single_expired_history(logged, db, app):  # No 16
    client, u = logged
    tok = cookie(client)
    db.execute("UPDATE admin_session SET expires_at = now() - interval '1 minute' WHERE token_hash=%s",
               (auth.token_hash(tok),))
    assert client.get('/api/auth/me').status_code == 401
    client2 = app.test_client()
    client2.set_cookie(COOKIE, tok)
    assert client2.get('/api/auth/me').status_code == 401
    assert len(history(db, u['user_id'], result='EXPIRED')) == 1


def test_activity_refresh_vs_background(logged, db):  # No 16
    client, _ = logged
    h = auth.token_hash(cookie(client))
    q = 'SELECT last_activity_at, expires_at FROM admin_session WHERE token_hash=%s'
    db.execute("UPDATE admin_session SET last_activity_at = now() - interval '10 minutes', "
               "expires_at = now() + interval '5 minutes' WHERE token_hash=%s", (h,))
    base = db.execute(q, (h,)).fetchone()
    assert client.get('/api/auth/me', headers={'X-Background': '1'}).status_code == 200
    assert db.execute(q, (h,)).fetchone() == base
    assert client.get('/api/auth/me').status_code == 200
    after = db.execute(q, (h,)).fetchone()
    assert after['last_activity_at'] > base['last_activity_at'] and after['expires_at'] > base['expires_at']


def test_absolute_expiry_caps_expires_at(logged, db):  # No 16
    client, u = logged
    h = auth.token_hash(cookie(client))
    ab = int(setting('auth.session_absolute_hours'))
    db.execute("UPDATE admin_session SET created_at = now() - make_interval(hours => %s) WHERE token_hash=%s", (ab + 1, h))
    client.get('/api/auth/me')
    s = db.execute("SELECT expires_at <= created_at + make_interval(hours => %s) AS capped FROM admin_session "
                   "WHERE token_hash=%s", (ab, h)).fetchone()
    assert s['capped']
    assert client.get('/api/auth/me').status_code == 401
    assert len(history(db, u['user_id'], result='EXPIRED')) == 1


def test_absolute_expiry_first_request_rejected(logged, db):  # No 16 (엄격: 절대 만료를 넘긴 첫 요청도 거절돼야 함)
    client, _ = logged
    ab = int(setting('auth.session_absolute_hours'))
    db.execute("UPDATE admin_session SET created_at = now() - make_interval(hours => %s) WHERE token_hash=%s",
               (ab + 1, auth.token_hash(cookie(client))))
    assert client.get('/api/auth/me').status_code == 401


# ───────── 접근 제어 ─────────

def test_dev_routes_admin_only(app, mk_user):  # Q4
    if app.config['APP_PROFILE'] != 'dev':
        pytest.skip('APP_PROFILE != dev')
    a = app.test_client()
    do_login(a, mk_user('ANALYST'))
    assert a.post('/api/dev/detect', json={}).status_code == 403
    assert a.post('/api/dev/simulate/__none__', json={}).status_code == 403
    adm = app.test_client()
    do_login(adm, mk_user('ADMIN'))
    assert adm.post('/api/dev/simulate/__none__', json={}).status_code not in (401, 403)
    assert app.test_client().post('/api/dev/detect', json={}).status_code == 401


def test_dev_routes_not_registered_in_prod(monkeypatch):  # Q4
    from config import Config
    monkeypatch.setattr(Config, 'APP_PROFILE', 'prod')
    a = run.create_app()
    assert not any(r.rule.startswith('/api/dev') for r in a.url_map.iter_rules())


def test_viewer_cannot_write(app, mk_user):  # require_writable
    c = app.test_client()
    do_login(c, mk_user('VIEWER'))
    r = c.patch('/api/rules/999999999/active', json={'is_active': True})
    assert r.status_code == 403
    assert c.get('/api/rules').status_code == 200


# ───────── CSRF ─────────

def test_non_json_content_type_415(logged):  # Q7
    client, _ = logged
    for m in ('post', 'put', 'patch'):
        r = getattr(client, m)('/api/rules', data='a=b', content_type='application/x-www-form-urlencoded')
        assert r.status_code == 415, m
    assert client.post('/api/auth/login', data='x', content_type='text/plain').status_code == 415


def test_origin_check(logged):  # Q7
    client, _ = logged
    body = {'is_active': True}
    url = '/api/rules/999999999/active'
    assert client.patch(url, json=body, headers={'Origin': 'http://evil.example'}).status_code == 403
    assert client.patch(url, json=body, headers={'Origin': 'http://localhost'}).status_code != 403
    assert client.patch(url, json=body).status_code != 403
    assert client.post('/api/auth/login', json={}, headers={'Origin': 'http://evil.example'}).status_code == 403


# ───────── 세션 고정 ─────────

def test_session_fixation(logged, app, db):  # Q7
    client, u = logged
    old = cookie(client)
    assert do_login(client, u).status_code == 200
    new = cookie(client)
    assert new and new != old
    assert session_row(db, old)['revoked_at'] is not None
    other = app.test_client()
    other.set_cookie(COOKIE, old)
    assert other.get('/api/auth/me').status_code == 401
    assert client.get('/api/auth/me').status_code == 200


# ───────── 비밀번호 변경 ─────────

def chpw(client, cur, new, conf=None):
    return client.post('/api/auth/password', json={
        'current_password': cur, 'new_password': new, 'new_password_confirm': new if conf is None else conf})


def test_chpw_wrong_current(logged):  # No 20
    client, u = logged
    assert chpw(client, 'Nope-1234!', pad('Brand-New9!x')).status_code == 400


def test_chpw_confirm_mismatch(logged):  # No 21
    client, u = logged
    assert chpw(client, u['password'], pad('Brand-New9!x'), pad('Brand-New9!y')).status_code == 400


def _problem_case(logged, new, frag):
    client, u = logged
    r = chpw(client, u['password'], new(u))
    assert r.status_code == 400
    assert any(frag in p for p in r.json['problems']), r.json


def test_chpw_too_short(logged):  # No 19
    _problem_case(logged, lambda u: 'Ab1!', '이상이어야')


def test_chpw_too_long(logged):  # No 19
    _problem_case(logged, lambda u: pad('Aa1!', pw_max() + 1), '이하여야')


def test_chpw_no_letter(logged):  # No 19
    _problem_case(logged, lambda u: ('1234567890!!' * 20)[:pw_min() + 2], '영문')


def test_chpw_no_digit(logged):  # No 19
    _problem_case(logged, lambda u: ('abcdefghij!!' * 20)[:pw_min() + 2], '숫자')


def test_chpw_no_special(logged):  # No 19
    _problem_case(logged, lambda u: ('abcdefghij12' * 20)[:pw_min() + 2], '특수문자')


def test_chpw_contains_login_id(logged):  # No 19
    _problem_case(logged, lambda u: u['login_id'].upper() + '!1', '아이디')


def test_chpw_same_as_current(logged):  # No 19
    _problem_case(logged, lambda u: u['password'], '현재 비밀번호와')


def test_chpw_success(logged, app, db):  # No 20-22
    client, u = logged
    other = app.test_client()
    do_login(other, u)
    old_tok = cookie(client)
    db.execute("UPDATE admin_user SET password_changed_at = now() - interval '1 day' WHERE user_id=%s", (u['user_id'],))
    before = get_user(db, u['user_id'])['password_changed_at']
    new = pad('Brand-New9!' + uuid.uuid4().hex[:4])
    r = chpw(client, u['password'], new)
    assert r.status_code == 200
    new_tok = cookie(client)
    assert new_tok and new_tok != old_tok
    assert client.get('/api/auth/me').status_code == 200
    assert other.get('/api/auth/me').status_code == 401
    assert session_row(db, old_tok)['revoked_at'] is not None
    assert get_user(db, u['user_id'])['password_changed_at'] > before
    fresh = app.test_client()
    assert do_login(fresh, u).status_code == 401
    assert do_login(fresh, u, new).status_code == 200
    a = db.execute("SELECT * FROM admin_audit_log WHERE action='PASSWORD_CHANGE' AND target_id=%s",
                   (str(u['user_id']),)).fetchall()
    assert len(a) == 1 and a[0]['before_value'] is None and a[0]['after_value'] is None
    assert a[0]['user_id'] == u['user_id']
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE summary LIKE %s", (f'%{new}%',)).fetchone()['n'] == 0


def test_chpw_five_wrong_current_logs_out(logged, db):  # No 22
    client, u = logged
    tok = cookie(client)
    n = lock_n()
    rs = [chpw(client, 'Nope-1234!', pad('Brand-New9!x')) for _ in range(n)]
    assert [r.status_code for r in rs] == [400] * (n - 1) + [401]
    assert session_row(db, tok)['revoked_at'] is not None
    assert client.get('/api/auth/me').status_code == 401


# ───────── 작업자 기록 ─────────

def test_operator_recorded(logged, db):  # 작업자 기록
    client, u = logged
    name = 't-' + uuid.uuid4().hex[:10]
    r = client.post('/api/collect-targets', json={
        'name': name, 'ip_address': uniq_ip(), 'log_type_code': 'AUTH',
        'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'})
    assert r.status_code in (200, 201), r.json
    t = db.execute('SELECT target_id, created_by FROM collect_target WHERE name=%s', (name,)).fetchone()
    assert t['created_by'] == u['user_id']
    a = db.execute("SELECT user_id FROM admin_audit_log WHERE target_table='collect_target' AND target_id=%s",
                   (str(t['target_id']),)).fetchall()
    assert a and all(x['user_id'] == u['user_id'] for x in a)


# ───────── CLI create-admin ─────────

def test_cli_create_admin(app, db):  # No 24
    lid = 'cli_' + uuid.uuid4().hex[:8]

    def run_(pw):
        return app.test_cli_runner().invoke(
            args=['create-admin', lid, '--name', 'x', '--role', 'ADMIN', '--password', pw])
    assert run_('Ab1!' [:max(1, pw_min() - 1)]).exit_code != 0
    assert db.execute('SELECT 1 FROM admin_user WHERE login_id=%s', (lid,)).fetchone() is None
    good = pad('Good-Pw1234!')
    ok = run_(good)
    assert ok.exit_code == 0, ok.output
    h = db.execute('SELECT password_hash FROM admin_user WHERE login_id=%s', (lid,)).fetchone()['password_hash']
    assert h.startswith('$argon2id$')
    assert run_(good).exit_code != 0


# ───────── 타이밍 (수치만 출력) ─────────

def test_timing_report(client, mk_user):
    u = mk_user()

    def t(login_id):
        s = time.perf_counter()
        do_login(client, {'login_id': login_id, 'password': ''}, 'Bad-pass1!')
        return time.perf_counter() - s
    t(u['login_id'])  # warm-up
    ghost = [t('nouser_' + uuid.uuid4().hex[:8]) for _ in range(5)]
    wrong = [t(u['login_id']) for _ in range(5)]
    print(f'\n[timing] 없는ID median={statistics.median(ghost)*1000:.1f}ms  '
          f'틀린PW median={statistics.median(wrong)*1000:.1f}ms')

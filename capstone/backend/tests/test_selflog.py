"""SIEM 자체 기록 (Q6). syslog.syslog 를 monkeypatch 해 호출 내용만 확인한다 (실제 syslog 로는 보내지 않음)."""
import re
import uuid

import pytest

from config import Config
from conftest import do_login, lock_n, mk_target, uniq_ip
from logsupport import RECEIVED, load_rules, skew_warn, tz
from parser import engine
from services import selflog

TERMS = ('login_success', 'login_failed', 'account_locked', 'logout', 'admin_action')


@pytest.fixture
def sent(app, monkeypatch):
    """[(level, message)] — selflog 가 syslog 로 보내려던 내용"""
    out = []
    monkeypatch.setattr(selflog.syslog, 'syslog', lambda level, msg: out.append((level, msg)))   # 혹시 실제 전송 경로로 가도 막음
    monkeypatch.setattr(selflog.syslog, 'openlog', lambda *a, **k: None)
    monkeypatch.setattr(selflog, '_enqueue', lambda level, msg: out.append((level, msg)))        # 비동기 큐 대신 동기 기록
    monkeypatch.setitem(app.config, 'SIREN_SYSLOG_ENABLED', True)
    monkeypatch.setattr(Config, 'SIREN_SYSLOG_ENABLED', True)
    return out


def msgs(sent, event=None):
    ms = [m for _, m in sent]
    return [m for m in ms if event is None or m.startswith(f'event={event} ') or m == f'event={event}']


def field(msg, key):
    return selflog_kv(msg).get(key)


def selflog_kv(msg):
    return engine.parse_kv(msg)


@pytest.fixture(scope='module')
def rules_env(app):
    return load_rules()


def reparse_line(msg, rules_env):
    rules, _, types = rules_env
    raw = f'<85>Nov 29 22:00:05 siem siren[99]: {msg}'
    return engine.parse(raw, RECEIVED, rules, types, tz(), skew_warn())   # syslog 로 온 siren 줄은 generic (N1)


# ───────── 형식 함수 (순수) ─────────

def test_format_and_quote_unit():
    f = selflog.format_message
    assert f('login_failed', user='admin', src_ip='192.168.56.1', reason='BAD_PASSWORD') == \
        'event=login_failed user=admin src_ip=192.168.56.1 reason=BAD_PASSWORD'
    assert selflog.quote('a b') == '"a b"' and selflog.quote('x="y"') == '"x=\\"y\\""'
    assert selflog.quote('a\\b c') == '"a\\\\b c"' and selflog.quote('ab\\c') == 'ab\\c'
    assert selflog.quote('') == '""' and selflog.quote('\x00\x1b') == '""'
    assert f('logout', user=None, src_ip='::1') == 'event=logout src_ip=::1'
    for bad in ('Bad', 'a-b', 'a1', ''):
        with pytest.raises(ValueError):
            f('x', **{bad: 1})


@pytest.mark.parametrize('evil', ['evil\nevent=fake', 'a\rb', 'x\x1b[31m', 'tab\there', 'a\u0085b', 'z\x7f'])
def test_quote_strips_control_characters(evil):
    out = selflog.quote(evil)
    assert not re.search(r'[\x00-\x1f\x7f-\x9f]', out)
    assert len(f'event=x user={out}'.splitlines()) == 1


def test_disabled_sends_nothing(app, monkeypatch):
    out = []
    monkeypatch.setattr(selflog.syslog, 'syslog', lambda level, msg: out.append(msg))
    monkeypatch.setitem(app.config, 'SIREN_SYSLOG_ENABLED', False)
    monkeypatch.setattr(Config, 'SIREN_SYSLOG_ENABLED', False)
    c = app.test_client()
    c.post('/api/auth/login', json={'login_id': 'nobody', 'password': 'x'})
    assert out == []


# ───────── 로그인 · 로그아웃 ─────────

def test_login_success_and_logout(app, mk_user, sent):
    u = mk_user('ANALYST')
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    m = msgs(sent, 'login_success')
    assert len(m) == 1
    kv = selflog_kv(m[0])
    assert kv['user'] == u['login_id'] and kv['src_ip'] == '127.0.0.1' and kv['role'] == 'ANALYST'
    assert sent[0][0] == selflog.NOTICE
    assert c.post('/api/auth/logout', json={}).status_code == 200
    lo = msgs(sent, 'logout')
    assert len(lo) == 1 and selflog_kv(lo[0])['user'] == u['login_id'] and selflog_kv(lo[0])['src_ip'] == '127.0.0.1'
    # 이미 로그아웃된 세션을 다시 로그아웃해도 기록은 늘지 않는다
    c.post('/api/auth/logout', json={})
    assert len(msgs(sent, 'logout')) == 1


def test_login_failures_reasons_and_level(app, mk_user, sent):
    u = mk_user()
    c = app.test_client()
    do_login(c, u, 'Wrong-pw1!')
    c.post('/api/auth/login', json={'login_id': 'nouser_' + uuid.uuid4().hex[:6], 'password': 'x'})
    ms = msgs(sent, 'login_failed')
    assert [selflog_kv(m)['reason'] for m in ms] == ['BAD_PASSWORD', 'NO_USER']
    assert all(lv == selflog.WARNING for lv, m in sent if m.startswith('event=login_failed'))


def _normalized(ms, login_id):
    out = []
    for m in ms:
        m = m.replace(login_id, '<ID>')
        m = re.sub(r'reason=(BAD_PASSWORD|NO_USER)', 'reason=FAIL', m)
        out.append(m)
    return out


def test_real_and_ghost_lock_same_format(app, mk_user, sent):
    n = lock_n()
    real = mk_user()
    ghost = 'ghost_' + uuid.uuid4().hex[:8]
    c = app.test_client()
    for _ in range(n + 1):                                  # n 회 실패로 잠금, 이후 1회는 잠금 중 시도
        do_login(c, real, 'Wrong-pw1!')
    real_msgs = list(m for _, m in sent)
    sent.clear()
    for _ in range(n + 1):
        c.post('/api/auth/login', json={'login_id': ghost, 'password': 'Wrong-pw1!'})
    ghost_msgs = list(m for _, m in sent)
    assert _normalized(real_msgs, real['login_id']) == _normalized(ghost_msgs, ghost)
    assert sum(m.startswith('event=account_locked') for m in real_msgs) == 1
    assert real_msgs[-1].endswith('reason=LOCKED') or 'reason=LOCKED' in real_msgs[-1]
    assert not any(m.startswith('event=admin_action') for m in real_msgs + ghost_msgs)    # 실제 잠금도 admin_action 없음
    lock = next(m for m in real_msgs if m.startswith('event=account_locked'))
    assert selflog_kv(lock) == {'event': 'account_locked', 'user': real['login_id'], 'src_ip': '127.0.0.1'}


def test_inactive_account_reason(app, mk_user, sent, db):
    u = mk_user()
    db.execute('UPDATE admin_user SET is_active=false WHERE user_id=%s', (u['user_id'],))
    do_login(app.test_client(), u)
    assert selflog_kv(msgs(sent, 'login_failed')[0])['reason'] == 'INACTIVE'


# ───────── admin_action · 롤백 · 커밋 ─────────

def _target_body():
    return {'name': 't-' + uuid.uuid4().hex[:8], 'ip_address': uniq_ip(), 'log_type_code': 'AUTH',
            'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'}


def test_audit_records_admin_action_after_commit(logged, sent):
    client, user = logged
    sent.clear()
    r = client.post('/api/collect-targets', json=_target_body())
    assert r.status_code == 201
    m = msgs(sent, 'admin_action')
    assert len(m) == 1
    kv = selflog_kv(m[0])
    assert kv['user'] == user['login_id'] and kv['role'] == 'ADMIN' and kv['action'] == 'CREATE'
    assert kv['target'] == f"collect_target:{r.json['target_id']}" and kv['src_ip'] == '127.0.0.1'
    assert kv['menu'] and kv['summary']


def test_rolled_back_request_not_logged(logged, sent, db, monkeypatch):
    import routes.collect_target as rct
    client, _ = logged
    sent.clear()
    body = _target_body()

    def boom(*a, **k):
        raise RuntimeError('after audit')
    monkeypatch.setattr(rct, 'jsonify', boom)                # audit() 호출 뒤에 실패 -> 롤백
    r = client.post('/api/collect-targets', json=body)
    assert r.status_code == 500
    assert msgs(sent, 'admin_action') == []
    assert db.execute('SELECT 1 FROM collect_target WHERE name=%s', (body['name'],)).fetchone() is None


def test_conflict_409_not_logged(logged, sent):
    client, _ = logged
    body = _target_body()
    assert client.post('/api/collect-targets', json=body).status_code == 201
    sent.clear()
    assert client.post('/api/collect-targets', json=body | {'ip_address': uniq_ip()}).status_code == 409   # 이름 중복
    assert client.post('/api/collect-targets', json=_target_body() | {'ip_address': body['ip_address']}
                       ).status_code == 409                                                               # IP 중복
    assert msgs(sent, 'admin_action') == []


def test_password_change_message_has_no_secrets(logged, sent, app):
    client, user = logged
    new = 'Brand-New9!' + uuid.uuid4().hex[:6]
    token = client.get_cookie(app.config['SESSION_TOKEN_COOKIE']).value
    sent.clear()
    do_login(app.test_client(), user, 'Wrong-pw1!')
    r = client.post('/api/auth/password', json={'current_password': user['password'], 'new_password': new,
                                                'new_password_confirm': new})
    assert r.status_code == 200
    new_token = client.get_cookie(app.config['SESSION_TOKEN_COOKIE']).value
    do_login(app.test_client(), user, new)
    blob = '\n'.join(m for _, m in sent)
    assert 'admin_action' in blob and 'PASSWORD_CHANGE' in blob
    for secret in (user['password'], new, 'Wrong-pw1!', token, new_token, '$argon2', 'password_hash'):
        assert secret not in blob, secret


# ───────── 줄 위조 · 왕복 ─────────

def test_login_id_cannot_forge_lines(app, sent, rules_env):
    c = app.test_client()
    evil = 'evil\nevent=login_success user=admin src_ip=9.9.9.9\rx'
    r = c.post('/api/auth/login', json={'login_id': evil, 'password': 'x'})
    assert r.status_code in (400, 401)
    for _, m in sent:
        assert '\n' not in m and '\r' not in m
    fails = msgs(sent, 'login_failed')
    if fails:                                                 # 기록이 남았다면 한 줄이고, key=value 로는 login_failed 1건으로만 읽힌다
        assert len(sent) == 1
        kv = selflog_kv(fails[0])
        assert kv['event'] == 'login_failed' and kv['src_ip'] == '127.0.0.1'
        assert kv['user'] == evil.replace(chr(10), '').replace(chr(13), '')
        assert list(kv).count('event') == 1
        # syslog 로 되돌아온 줄은 엔진에서 일반 Syslog (N1: siren_* 는 DB 감시가 만든다)
        assert reparse_line(fails[0], rules_env)['event_type_code'] == 'syslog_generic'


def test_quote_characters_roundtrip(app, sent):
    c = app.test_client()
    weird = 'a b"c=d' + chr(92) + 'e'
    c.post('/api/auth/login', json={'login_id': weird, 'password': 'x'})
    m = msgs(sent, 'login_failed')[0]
    assert selflog_kv(m)['user'] == weird


def test_messages_roundtrip_through_kv_and_engine_is_generic(app, mk_user, sent, rules_env):
    u = mk_user()
    c = app.test_client()
    do_login(c, u, 'Wrong-pw1!')
    assert do_login(c, u).status_code == 200
    c.post('/api/collect-targets', json=_target_body())
    for _ in range(lock_n()):
        do_login(app.test_client(), u, 'Wrong-pw1!')
    c.post('/api/auth/logout', json={})
    events_seen = set()
    for _, m in sent:
        kv = selflog_kv(m)
        events_seen.add(kv['event'])
        again = dict(kv)
        assert selflog.format_message(again.pop('event'), **again) == m                 # 형식 왕복
        assert reparse_line(m, rules_env)['event_type_code'] == 'syslog_generic'         # N1
    assert events_seen >= {'login_success', 'login_failed', 'account_locked', 'logout', 'admin_action'}


# ───────── CLI (요청 밖) ─────────

def test_cli_audit_sent_immediately(app, sent):
    lid = 'cli_' + uuid.uuid4().hex[:8]
    r = app.test_cli_runner().invoke(args=['create-admin', lid, '--name', 'x', '--role', 'ADMIN',
                                           '--password', 'Good-Pw1234!xx'])
    assert r.exit_code == 0, r.output
    m = msgs(sent, 'admin_action')
    assert len(m) == 1
    kv = selflog_kv(m[0])
    assert kv['action'] == 'CREATE' and 'user' not in kv and 'Good-Pw1234' not in m[0]

import os
import sys
import uuid

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)

from dotenv import dotenv_values  # noqa: E402

_env = dotenv_values(os.path.join(BACKEND, '.env'))
# 테스트 DB 이름: 환경변수 DB_TEST_NAME -> backend/.env 의 DB_TEST_NAME -> siren_test
TEST_DB = os.environ.get('DB_TEST_NAME') or _env.get('DB_TEST_NAME') or 'siren_test'
PROD_DB = os.environ.get('DB_NAME') or _env.get('DB_NAME')   # 운영 DB (.env 의 DB_NAME)
if TEST_DB == PROD_DB:
    raise SystemExit(f'테스트 DB({TEST_DB}) 가 운영 DB 와 같음 - 중단')

# config.py 는 import 시점에 환경변수를 읽는다 -> run import 전에 설정
os.environ['DB_NAME'] = TEST_DB
os.environ['DETECTION_ENABLED'] = '0'
os.environ['SIREN_SYSLOG_ENABLED'] = '0'   # 테스트 중 SIEM 자체 기록이 실제 syslog(-> 운영 DB)로 나가지 않게

import pytest  # noqa: E402

import run  # noqa: E402
from database.db import connect  # noqa: E402
from services import auth, settings  # noqa: E402


@pytest.fixture(scope='session')
def app():
    c = connect(run.app.config)
    name = c.execute('SELECT current_database() AS d').fetchone()['d']
    c.close()
    if name != TEST_DB or name == PROD_DB:
        pytest.exit(f'잘못된 DB({name}) - 중단', returncode=2)
    return run.app


@pytest.fixture(scope='session', autouse=True)
def _deactivate_leftover_targets(app):
    """이전 실행이 남긴 테스트 대상(198.18.0.0/15)은 비활성화 (siren_test 전용)"""
    c = connect(app.config)
    c.autocommit = True
    c.execute("UPDATE collect_target SET is_active = false WHERE is_active AND ip_address <<= '198.18.0.0/15'::inet")
    c.close()


@pytest.fixture(autouse=True)
def _net_allow_loopback(app, monkeypatch):
    """REST 모의 서버(127.0.0.1) 허용. 차단 테스트는 이 값을 다시 덮어쓴다."""
    import collector.sources as src
    from collector import netpolicy
    monkeypatch.setitem(app.config, 'REST_ALLOWED_PRIVATE', '127.0.0.0/8')
    monkeypatch.setattr(src, '_allow', netpolicy.parse_allowlist('127.0.0.0/8')[0])


@pytest.fixture(autouse=True)
def _clear(app):
    settings.clear_cache()
    yield
    settings.clear_cache()


@pytest.fixture
def db(app):
    c = connect(app.config)
    c.autocommit = True
    yield c
    c.close()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def mk_user(app):
    def _mk(role='ADMIN', password=None):
        lid = 'tu_' + uuid.uuid4().hex[:8]
        pw = password or pad('Aa1!' + uuid.uuid4().hex[:10])
        c = connect(app.config)
        uid = auth.create_user(c, lid, '테스트', role, pw)
        c.commit()
        c.close()
        return {'login_id': lid, 'password': pw, 'user_id': uid, 'role': role}
    return _mk


def setting(key):
    """system_setting 값 (캐시 없이 직접 조회)"""
    c = connect(run.app.config)
    try:
        return c.execute('SELECT setting_value FROM system_setting WHERE setting_key = %s', (key,)).fetchone()['setting_value']
    finally:
        c.close()


def lock_n():
    return int(setting('auth.lock_fail_count'))


def pw_min():
    return int(setting('auth.password_min_length'))


def pw_max():
    return int(setting('auth.password_max_length'))


def pad(prefix, n=None):
    """prefix 뒤를 'x' 로 채워 최소 길이(또는 n) 이상으로"""
    n = n or pw_min() + 2
    return prefix + 'x' * max(0, n - len(prefix))


_ip_used = set()


def uniq_ip():
    """테스트 전용 IP (198.18.0.0/15 벤치마크 대역). 프로세스 안에서 중복 없음."""
    import random
    while True:
        ip = f'198.{random.choice((18, 19))}.{random.randint(0, 255)}.{random.randint(1, 254)}'
        if ip in _ip_used:
            continue
        # 이전 실행이 siren_test 에 남긴 대상과도 겹치지 않게 DB 도 확인
        c = connect(run.app.config)
        try:
            taken = c.execute('SELECT 1 FROM collect_target WHERE ip_address = %s::inet', (ip,)).fetchone()
        finally:
            c.close()
        if not taken:
            _ip_used.add(ip)
            return ip


def mk_target(db, method='SYSLOG', protocol='UDP', ip=None, active=True, log_type='AUTH', **kw):
    """DB 에 직접 수집 대상을 만든다 -> dict(target_id, ip, name)."""
    ip = ip or uniq_ip()
    name = 't-' + uuid.uuid4().hex[:10]
    row = db.execute(
        """
        INSERT INTO collect_target (name, ip_address, log_type_code, collect_method, syslog_protocol, syslog_port,
                                    api_url, api_credential_ref, collect_cron, is_active)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING target_id
        """, (name, ip, log_type, method, protocol if method == 'SYSLOG' else None,
              int(setting('collect.syslog_default_port')) if method == 'SYSLOG' else None,
              kw.get('api_url'), kw.get('api_credential_ref'), kw.get('collect_cron'), active)).fetchone()
    return {'target_id': row['target_id'], 'ip': ip, 'name': name, 'log_type_code': log_type}


@pytest.fixture
def cfg(app):
    """수집기가 쓰는 config dict (DB_NAME 은 테스트 DB)"""
    from config import Config
    c = {k: getattr(Config, k) for k in dir(Config) if k.isupper()}
    assert c['DB_NAME'] == TEST_DB != PROD_DB
    return c


def do_login(client, user, password=None):
    return client.post('/api/auth/login',
                       json={'login_id': user['login_id'], 'password': password or user['password']})


@pytest.fixture
def logged(mk_user, app):
    """(client, user) 로그인된 ADMIN"""
    u = mk_user()
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    return c, u


def cookie(client):
    c = client.get_cookie(run.app.config['SESSION_TOKEN_COOKIE'])
    return c.value if c else None


def session_row(db, token):
    return db.execute('SELECT * FROM admin_session WHERE token_hash = %s',
                      (auth.token_hash(token),)).fetchone()


def history(db, user_id=None, login_id=None, result=None):
    q, a = 'SELECT *, host(client_ip) AS ip FROM login_history WHERE true', []
    if user_id is not None:
        q += ' AND user_id = %s'
        a.append(user_id)
    if login_id is not None:
        q += ' AND input_login_id = %s'
        a.append(login_id)
    if result:
        q += ' AND result = %s'
        a.append(result)
    return db.execute(q + ' ORDER BY history_id', a).fetchall()


def get_user(db, uid):
    return db.execute('SELECT * FROM admin_user WHERE user_id = %s', (uid,)).fetchone()

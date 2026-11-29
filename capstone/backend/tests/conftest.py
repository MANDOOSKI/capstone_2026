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

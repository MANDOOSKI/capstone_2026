"""실제 PostgreSQL의 임시 테이블에서 인증 트랜잭션을 검증합니다.

public 데이터는 수정하지 않으며 테스트 종료 시 연결을 닫아 전부 롤백합니다.
더미 데이터 적재 후 실행하세요.
"""
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

import bcrypt
import psycopg
from psycopg.types.json import Jsonb

from app import create_app
from config import connect
from security import hash_token

HEADERS = {'X-SIEM-Request': '1'}
PASSWORD = 'Original!Pass2026'


class SharedConnection:
    def __init__(self, connection):
        self.connection = connection

    def __getattr__(self, key):
        return getattr(self.connection, key)

    def close(self):
        pass


class AuthTests(unittest.TestCase):
    def setUp(self):
        try:
            self.connection = connect()
        except psycopg.Error:
            self.skipTest('PostgreSQL 연결 불가: .env와 실행 환경을 확인하세요.')
        self.addCleanup(self.connection.close)
        exists = self.connection.execute("SELECT to_regclass('public.admin_user') AS name").fetchone()['name']
        if not exists:
            self.skipTest('먼저 더미 데이터를 적재하세요.')
        for table in ('admin_user', 'admin_session', 'login_history', 'admin_audit_log', 'system_setting'):
            self.connection.execute(f'CREATE TEMP TABLE {table} (LIKE public.{table} INCLUDING ALL)')
        for key, value in [('auth.lock_fail_count', 3), ('auth.lock_minutes', 15), ('auth.session_idle_min', 1), ('auth.password_min_length', 10)]:
            self.connection.execute('INSERT INTO pg_temp.system_setting(setting_key,setting_value) VALUES (%s,%s)', (key, Jsonb(value)))
        hashed = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
        for login_id, active, role in [('testadmin', True, 'ADMIN'), ('testviewer', True, 'VIEWER'), ('disabled', False, 'VIEWER')]:
            self.connection.execute('INSERT INTO pg_temp.admin_user(login_id,password_hash,display_name,is_active,role) VALUES (%s,%s,%s,%s,%s)', (login_id, hashed, '검증 계정', active, role))
        patcher = patch('app.connect', return_value=SharedConnection(self.connection))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app = create_app({'TESTING': True})
        self.client = self.app.test_client()

    def post(self, path, data=None, client=None):
        return (client or self.client).post('/api/auth/' + path, json=data or {}, headers=HEADERS)

    def login(self, password=PASSWORD, login_id='testadmin', client=None):
        return self.post('login', {'login_id': login_id, 'password': password}, client)

    def query(self, sql, params=()):
        return self.connection.execute(sql, params).fetchone()

    def test_login_cookie_hash_and_refresh(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        cookie = response.headers['Set-Cookie']
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Lax', cookie)
        token = self.client.get_cookie('siem_session').value
        self.assertEqual(self.query('SELECT token_hash FROM pg_temp.admin_session')['token_hash'], hash_token(token))
        # 비밀번호 변경 시각은 공개 필드이며 비밀번호·해시는 응답에 없어야 합니다.
        self.assertNotIn('password', response.json['user'])
        self.assertNotIn('password_hash', response.json['user'])
        self.assertNotIn(PASSWORD, str(response.json))
        self.assertNotIn(self.query('SELECT password_hash FROM pg_temp.admin_user WHERE login_id=%s', ('testadmin',))['password_hash'], str(response.json))
        self.assertEqual(self.client.get('/api/auth/me').status_code, 200)
        self.assertEqual(self.query('SELECT result FROM pg_temp.login_history')['result'], 'SUCCESS')

    def test_failure_lock_and_automatic_unlock(self):
        self.assertEqual(self.login('bad').status_code, 401)
        self.assertEqual(self.login('bad').status_code, 401)
        self.assertEqual(self.login('bad').status_code, 423)
        self.assertEqual(self.login().status_code, 423)
        self.assertEqual(self.query("SELECT count(*) AS n FROM pg_temp.admin_audit_log WHERE action='LOCK'")['n'], 1)
        self.connection.execute("UPDATE pg_temp.admin_user SET locked_until=now()-interval '1 minute' WHERE login_id='testadmin'")
        self.assertEqual(self.login().status_code, 200)
        user = self.query("SELECT failed_login_count,locked_until FROM pg_temp.admin_user WHERE login_id='testadmin'")
        self.assertEqual(user['failed_login_count'], 0)
        self.assertIsNone(user['locked_until'])

    def test_success_resets_failures(self):
        self.login('bad')
        self.assertEqual(self.login().status_code, 200)
        self.assertEqual(self.query("SELECT failed_login_count FROM pg_temp.admin_user WHERE login_id='testadmin'")['failed_login_count'], 0)

    def test_security_status_exposes_metadata_without_secrets_or_session_renewal(self):
        self.login()
        before = self.query('SELECT last_activity_at,expires_at FROM pg_temp.admin_session')
        response = self.client.get('/api/auth/security')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['password_storage']['algorithm'], 'bcrypt')
        self.assertEqual(response.json['password_storage']['cost'], 4)
        self.assertTrue(response.json['password_storage']['salt_included'])
        self.assertEqual(response.json['account']['login_id'], 'testadmin')
        self.assertEqual(before, self.query('SELECT last_activity_at,expires_at FROM pg_temp.admin_session'))
        stored = self.query("SELECT password_hash FROM pg_temp.admin_user WHERE login_id='testadmin'")['password_hash']
        token_hash = self.query('SELECT token_hash FROM pg_temp.admin_session')['token_hash']
        for secret in (PASSWORD, stored, token_hash, self.client.get_cookie('siem_session').value):
            self.assertNotIn(secret, response.get_data(as_text=True))
        self.assertNotIn('password_hash', response.json['account'])
        self.connection.execute("UPDATE pg_temp.admin_session SET last_activity_at=now()-interval '2 minutes'")
        self.assertEqual(self.client.get('/api/auth/security').status_code, 401)
        self.assertEqual(self.query("SELECT count(*) AS n FROM pg_temp.login_history WHERE result='EXPIRED'")['n'], 1)

    def test_security_status_admin_can_inspect_locked_account_and_audit(self):
        self.login()
        for _ in range(3):
            self.login('bad', login_id='testviewer')
        response = self.client.get('/api/auth/security?login_id=testviewer')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['account']['is_locked'])
        self.assertEqual(response.json['account']['failed_login_count'], 3)
        self.assertIsNotNone(response.json['account']['locked_until'])
        self.assertTrue(any(item['action'] == 'LOCK' for item in response.json['audits']))
        self.assertTrue(all(item['result'] in ('FAIL', 'LOCKED') for item in response.json['events']))
        self.assertEqual(self.client.get('/api/auth/security?login_id=missing').status_code, 404)

    def test_security_status_viewer_cannot_inspect_other_accounts(self):
        self.login(login_id='testviewer')
        self.assertEqual(self.client.get('/api/auth/security').status_code, 200)
        response = self.client.get('/api/auth/security?login_id=testadmin')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json['code'], 'FORBIDDEN')

    def test_login_returns_database_password_policy_and_change_enforces_it(self):
        self.connection.execute("UPDATE pg_temp.system_setting SET setting_value='16'::jsonb WHERE setting_key='auth.password_min_length'")
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['policy']['auth.password_min_length'], 16)
        self.assertEqual(self.client.get('/api/auth/status').json['policy'], response.json['policy'])
        original = self.query("SELECT password_hash FROM pg_temp.admin_user WHERE login_id='testadmin'")['password_hash']
        for new_password in ('Changed!Pass26', '영' * 30 + 'a1!'):
            response = self.post('password', {'current_password': PASSWORD, 'new_password': new_password, 'confirm_password': new_password})
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json['code'], 'PASSWORD_POLICY')
        self.assertEqual(self.query("SELECT password_hash FROM pg_temp.admin_user WHERE login_id='testadmin'")['password_hash'], original)
        self.assertEqual(self.query("SELECT count(*) AS n FROM pg_temp.admin_audit_log WHERE action='PASSWORD_CHANGE'")['n'], 0)

    def test_unknown_and_inactive_accounts(self):
        self.assertEqual(self.login(login_id='missing').status_code, 401)
        self.assertIsNone(self.query("SELECT user_id FROM pg_temp.login_history WHERE input_login_id='missing'")['user_id'])
        self.assertEqual(self.login(login_id='disabled').status_code, 403)
        self.assertEqual(self.query('SELECT count(*) AS n FROM pg_temp.admin_session')['n'], 0)

    def test_logout_revokes_old_cookie(self):
        self.login()
        token = self.client.get_cookie('siem_session').value
        self.assertEqual(self.post('logout').status_code, 200)
        self.client.set_cookie('siem_session', token)
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)
        self.assertEqual(self.query("SELECT count(*) AS n FROM pg_temp.login_history WHERE result='LOGOUT'")['n'], 1)

    def test_idle_expiry_is_recorded_once_and_status_does_not_extend(self):
        self.login()
        before = self.query('SELECT last_activity_at FROM pg_temp.admin_session')['last_activity_at']
        self.assertEqual(self.client.get('/api/auth/status').status_code, 200)
        self.assertEqual(before, self.query('SELECT last_activity_at FROM pg_temp.admin_session')['last_activity_at'])
        self.connection.execute("UPDATE pg_temp.admin_session SET last_activity_at=now()-interval '2 minutes'")
        self.assertEqual(self.client.get('/api/auth/status').status_code, 401)
        self.assertEqual(self.client.get('/api/auth/status').status_code, 401)
        self.assertEqual(self.query("SELECT count(*) AS n FROM pg_temp.login_history WHERE result='EXPIRED'")['n'], 1)

    def test_absolute_expiry_and_forged_session(self):
        self.client.set_cookie('siem_session', 'forged')
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)
        self.login()
        self.connection.execute("UPDATE pg_temp.admin_session SET expires_at=now()-interval '1 minute'")
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)

    def test_user_activity_renews_session(self):
        self.login()
        before = self.query('SELECT expires_at FROM pg_temp.admin_session')['expires_at']
        self.connection.execute("UPDATE pg_temp.admin_session SET last_activity_at=now()-interval '30 seconds'")
        self.assertEqual(self.post('activity').status_code, 200)
        after = self.query('SELECT expires_at FROM pg_temp.admin_session')['expires_at']
        self.assertGreaterEqual(after, before)

    def test_password_validation_and_no_plaintext_audit(self):
        self.login()
        base = {'current_password': PASSWORD, 'new_password': 'Changed!Pass2026', 'confirm_password': 'Changed!Pass2026'}
        for invalid in [dict(base, current_password='wrong'), dict(base, confirm_password='mismatch'), dict(base, new_password='short', confirm_password='short'), dict(base, new_password=PASSWORD, confirm_password=PASSWORD)]:
            self.assertEqual(self.post('password', invalid).status_code, 400)
        self.assertEqual(self.query("SELECT count(*) AS n FROM pg_temp.admin_audit_log WHERE action='PASSWORD_CHANGE'")['n'], 0)
        second = self.app.test_client()
        self.login(client=second)
        self.assertEqual(self.post('password', base).status_code, 200)
        self.assertEqual(second.get('/api/auth/me').status_code, 401)
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.login('Changed!Pass2026').status_code, 200)
        audit = self.query("SELECT * FROM pg_temp.admin_audit_log WHERE action='PASSWORD_CHANGE'")
        self.assertNotIn(PASSWORD, str(audit))
        self.assertNotIn('Changed!Pass2026', str(audit))
        stored = self.query("SELECT password_hash FROM pg_temp.admin_user WHERE login_id='testadmin'")['password_hash']
        self.assertTrue(stored.startswith('$2b$'))

    def test_history_is_scoped_by_role(self):
        self.login('bad')
        self.login(login_id='testviewer')
        response = self.client.get('/api/auth/history')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(all(row['input_login_id'] == 'testviewer' for row in response.json['items']))
        self.login()
        self.assertGreaterEqual(len(self.client.get('/api/auth/history').json['items']), 3)

    def test_csrf_and_invalid_payload(self):
        self.assertEqual(self.client.post('/api/auth/login', json={}).status_code, 403)
        self.assertEqual(self.client.post('/api/auth/login', json={}, headers={**HEADERS, 'Origin': 'https://foreign.invalid'}).status_code, 403)
        self.assertEqual(self.post('login', {'login_id': [], 'password': 3}).status_code, 400)
        self.assertEqual(self.client.get('/api/dashboard').status_code, 401)


if __name__ == '__main__':
    unittest.main()

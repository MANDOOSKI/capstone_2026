"""소켓이나 DB 없이 HTTP 입력 검증·인증 경계·오류 응답을 검사합니다."""
import unittest
from unittest.mock import patch

import psycopg

from app import create_app


class ApiBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app({'TESTING': True}).test_client()

    def test_all_private_endpoints_require_a_session(self):
        for path in ('/api/auth/me', '/api/auth/status', '/api/auth/history', '/api/auth/security', '/api/dashboard'):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json['code'], 'UNAUTHENTICATED')
                self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_csrf_rejects_cross_origin_and_missing_header(self):
        for headers in ({}, {'X-SIEM-Request': '1', 'Origin': 'https://foreign.invalid'}):
            response = self.client.post('/api/auth/login', json={}, headers=headers)
            self.assertEqual(response.status_code, 403)

    def test_invalid_login_payloads_never_reach_database(self):
        with patch('app.connect') as connection:
            for payload in ({}, [], {'login_id': [], 'password': 'p'}, {'login_id': 'x', 'password': 5}, {'login_id': ' ', 'password': 'p'}, {'login_id': 'x'*51, 'password': 'p'}):
                response = self.client.post('/api/auth/login', json=payload, headers={'X-SIEM-Request': '1'})
                self.assertEqual(response.status_code, 400)
            connection.assert_not_called()

    def test_database_failure_hides_internal_details(self):
        with patch('app.connect', side_effect=psycopg.OperationalError('secret-password')):
            response = self.client.get('/api/health')
            self.assertEqual(response.status_code, 503)
            self.assertNotIn('secret-password', response.get_data(as_text=True))

    def test_unknown_path_is_json(self):
        response = self.client.get('/api/unknown')
        self.assertEqual(response.status_code, 404)
        self.assertIsNotNone(response.json)


if __name__ == '__main__':
    unittest.main()

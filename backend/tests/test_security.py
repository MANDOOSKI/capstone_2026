"""순수 보안 함수 검증: DB 연결 없이 실행할 수 있습니다."""
import unittest

import bcrypt

from security import check_password, hash_token, new_token, password_errors


class SecurityTests(unittest.TestCase):
    def test_bcrypt_verification_and_salt(self):
        first = bcrypt.hashpw(b'Very!Good2026', bcrypt.gensalt(rounds=4)).decode()
        second = bcrypt.hashpw(b'Very!Good2026', bcrypt.gensalt(rounds=4)).decode()
        self.assertNotEqual(first, second)
        self.assertTrue(check_password('Very!Good2026', first))
        self.assertFalse(check_password('wrong', first))
        self.assertFalse(check_password('x' * 73, first))

    def test_policy_reports_missing_requirements(self):
        self.assertEqual(password_errors('Valid!Pass2026', 10), [])
        self.assertEqual(len(password_errors('', 10)), 4)
        self.assertTrue(password_errors('영' * 30 + 'a1!', 10))
        self.assertTrue(password_errors('onlyLettersabcdefgh', 10))
        self.assertTrue(password_errors('Valid!Pass2026', 20))

    def test_session_tokens_are_random_and_stored_as_hashes(self):
        first, second = new_token(), new_token()
        self.assertNotEqual(first, second)
        self.assertEqual(len(hash_token(first)), 64)
        self.assertNotEqual(hash_token(first), first)
        self.assertEqual(hash_token(first), hash_token(first))


if __name__ == '__main__':
    unittest.main()

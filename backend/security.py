"""비밀번호 정책과 세션 토큰 처리. 비밀번호는 로그에 남기지 않습니다."""
import hashlib
import re
import secrets

import bcrypt


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def new_token():
    return secrets.token_urlsafe(48)


def check_password(password, stored):
    if not isinstance(password, str) or len(password.encode()) > 72:
        return False
    return bcrypt.checkpw(password.encode(), stored.encode())


def password_errors(password, minimum):
    errors = []
    if len(password) < minimum:
        errors.append(f'비밀번호는 {minimum}자 이상이어야 합니다.')
    if len(password.encode()) > 72:
        errors.append('비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.')
    if not re.search(r'[a-zA-Z]', password):
        errors.append('영문을 포함해야 합니다.')
    if not re.search(r'[0-9]', password):
        errors.append('숫자를 포함해야 합니다.')
    if not re.search(r'[^\w\s]', password):
        errors.append('특수문자를 포함해야 합니다.')
    return errors

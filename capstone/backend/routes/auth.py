"""1. 로그인 및 인증 관리 API + 전역 인증 가드 + 계정 CLI (No 1–24).

가드 규칙 (설계 결정 Q4 · Q7)
- /api/* 는 로그인 필수. 예외: GET /api/health, GET /api/auth/policy, POST /api/auth/login, POST /api/auth/logout
- /api/dev/* 는 ADMIN 만
- 변경 요청(POST/PUT/PATCH/DELETE): Origin 이 있으면 자기 호스트여야 하고, DELETE 외에는 JSON 본문만 받는다
  (예외: MULTIPART_PATHS 의 파일 업로드는 multipart 허용, 대신 Origin 필수)
- 요청 헤더 X-Background: 1 (자동 폴링)은 세션 활동으로 치지 않는다
"""
import functools
import re
import threading
from urllib.parse import urlsplit

import click
from flask import Blueprint, current_app, g, jsonify, request

from database.db import get_db
from services import auth
from services.common import audit, register_error_handlers

bp = Blueprint('auth', __name__, url_prefix='/api/auth')
register_error_handlers(bp)

PUBLIC = {
    ('GET', '/api/health'),
    ('GET', '/api/auth/policy'),
    ('POST', '/api/auth/login'),
    ('POST', '/api/auth/logout'),
}
MUTATING = {'POST', 'PUT', 'PATCH', 'DELETE'}
# JSON 대신 multipart/form-data 를 받는 경로 (파일 업로드 No 41). 정확히 일치하는 경로만 허용한다.
# 로그인 필수 · Origin 검사는 그대로 적용되고, 본문 상한은 해당 라우트가 요청별로 올린다 (routes/collect.py)
MULTIPART_PATHS = (('POST', re.compile(r'/api/collect-targets/[0-9]+/uploads')),)


def _multipart_allowed():
    return request.mimetype == 'multipart/form-data' and any(
        request.method == m and p.fullmatch(request.path) for m, p in MULTIPART_PATHS)


def _cookie_name():
    return current_app.config['SESSION_TOKEN_COOKIE']


def _token():
    return request.cookies.get(_cookie_name())


def _set_cookie(resp, token):
    resp.set_cookie(_cookie_name(), token, httponly=True, samesite='Strict', path='/',
                    secure=current_app.config['SESSION_COOKIE_SECURE'])
    return resp


def _clear_cookie(resp):
    resp.delete_cookie(_cookie_name(), path='/', httponly=True, samesite='Strict',
                       secure=current_app.config['SESSION_COOKIE_SECURE'])
    return resp


def _respond(status, body, token=None, clear=False):
    resp = jsonify(body)
    resp.status_code = status
    if token:
        _set_cookie(resp, token)
    elif clear:
        _clear_cookie(resp)
    return resp


# CSRF 방어는 SameSite=Strict + JSON 강제 + Origin 검사에 기댄다. 교차 출처 CORS 허용(flask-cors 등)을
# 추가하면 이 방어가 무너지므로 CSRF 토큰을 먼저 도입할 것.
@bp.before_app_request
def guard():
    if not request.path.startswith('/api/'):
        return None
    if request.method in MUTATING:
        origin = request.headers.get('Origin')
        if origin is not None and urlsplit(origin).netloc != request.host:
            return jsonify(error='허용되지 않은 요청 출처입니다.'), 403
        if _multipart_allowed():
            # multipart 는 교차 출처 <form> 이 사전 요청(preflight) 없이 보낼 수 있는 형식이라 JSON 강제의
            # CSRF 방어가 빠진다. 대신 Origin 헤더를 필수로 받는다 (브라우저는 POST 에 항상 Origin 을 붙인다)
            if origin is None:
                return jsonify(error='허용되지 않은 요청 출처입니다.'), 403
        elif request.method != 'DELETE' and request.mimetype != 'application/json':
            return jsonify(error='JSON 형식으로 요청하세요.'), 415
    if (request.method, request.path) in PUBLIC:
        g.auth_user = None
        return None

    user = auth.authenticate(get_db(), _token(), request.remote_addr,
                             background=request.headers.get('X-Background') == '1')
    if user is None:
        g.auth_user = None
        return _respond(401, {'error': '로그인이 필요합니다.'}, clear=_token() is not None)
    g.auth_user = user   # services.common.current_user() 가 이 값을 쓴다
    if request.path.startswith('/api/dev/') and user['role'] != 'ADMIN':
        return jsonify(error='관리자(ADMIN)만 사용할 수 있습니다.'), 403
    return None


@bp.after_app_request
def security_headers(resp):
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


def _hash_limited(view):
    """해시 계산 라우트의 프로세스 전역 동시 처리 상한 (AUTH_MAX_CONCURRENT). 넘치면 DB 작업 없이 429."""
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        slots = current_app.extensions.setdefault(
            'auth_hash_slots', threading.BoundedSemaphore(current_app.config['AUTH_MAX_CONCURRENT']))
        if not slots.acquire(blocking=False):
            return jsonify(error='요청이 많습니다. 잠시 후 다시 시도하세요.'), 429
        try:
            return view(*args, **kwargs)
        finally:
            slots.release()
    return wrapper


@bp.get('/policy')
def policy():
    """로그인 화면 안내 문구([N]회 · [M]분 · 자동 로그아웃 분)와 비밀번호 규칙."""
    return jsonify(auth.policy(get_db()))


@bp.post('/login')
@_hash_limited
def login():
    data = request.get_json(silent=True) or {}
    status, body, token = auth.login(get_db(), data.get('login_id'), data.get('password'),
                                     request.remote_addr, request.user_agent.string, _token())
    return _respond(status, body, token)


@bp.post('/logout')
def logout():
    auth.logout(get_db(), _token(), request.remote_addr)
    return _respond(200, {'message': '로그아웃되었습니다.'}, clear=True)


@bp.get('/me')
def me():
    return jsonify(auth.me(g.auth_user))


@bp.post('/password')
@_hash_limited
def change_password():
    data = request.get_json(silent=True) or {}
    status, body, token = auth.change_password(
        get_db(), g.auth_user, data.get('current_password'), data.get('new_password'),
        data.get('new_password_confirm'), request.remote_addr, request.user_agent.string)
    return _respond(status, body, token, clear=status == 401)


# ───────────── 계정 CLI (설계 결정 Q3) ─────────────
#   flask --app run create-admin admin --name 관리자 --role ADMIN
#   flask --app run unlock-admin admin

def register_cli(app):
    @app.cli.command('create-admin')
    @click.argument('login_id')
    @click.option('--name', 'display_name', required=True, help='화면 표시 이름')
    @click.option('--role', type=click.Choice(['ADMIN', 'ANALYST', 'VIEWER']), default='ADMIN')
    @click.password_option('--password', prompt='비밀번호', confirmation_prompt='비밀번호 확인',
                           help='쉘 히스토리에 남으므로 생략하고 프롬프트 입력 권장')
    def create_admin(login_id, display_name, role, password):
        """관리자 계정 생성 (비밀번호는 정책 검사 후 Argon2id 해시로 저장)."""
        conn = get_db()
        if conn.execute('SELECT 1 FROM admin_user WHERE login_id = %s', (login_id,)).fetchone():
            raise click.ClickException(f"이미 있는 아이디입니다: {login_id}")
        try:
            user_id = auth.create_user(conn, login_id, display_name, role, password)
        except ValueError as e:
            raise click.ClickException(str(e)) from None
        # CLI 는 요청 컨텍스트가 없어 작업자(user_id) · client_ip 는 NULL 로 기록된다
        audit(conn, auth.MENU, 'CREATE', 'admin_user', user_id, None,
              {'login_id': login_id, 'role': role}, f"'{login_id}' 계정 생성 (CLI)")
        click.echo(f'생성 완료: {login_id} (user_id={user_id}, role={role})')

    @app.cli.command('unlock-admin')
    @click.argument('login_id')
    def unlock_admin(login_id):
        """로그인 제한 즉시 해제 (실패 횟수도 0으로)."""
        conn = get_db()
        row = auth.unlock_user(conn, login_id)
        if row is None:
            raise click.ClickException(f'없는 아이디입니다: {login_id}')
        audit(conn, auth.MENU, 'UNLOCK', 'admin_user', row['user_id'], None, None,
              f"'{login_id}' 계정 로그인 제한 해제 (CLI)")
        click.echo(f'해제 완료: {login_id}')

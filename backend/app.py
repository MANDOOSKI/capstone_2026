"""WBS 인증 관리: PostgreSQL 기반 로그인·잠금·세션·비밀번호 변경."""
import os
import re
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import psycopg
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from config import connect
from security import check_password, hash_token, new_token, password_errors

COOKIE = 'siem_session'
DEFAULTS = {
    'auth.session_idle_min': 30,
    'auth.lock_fail_count': 5,
    'auth.lock_minutes': 15,
    'auth.password_min_length': 10,
}
DUMMY_HASH = bcrypt.hashpw(b'unused-placeholder', bcrypt.gensalt()).decode()


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=16 * 1024, COOKIE_SECURE=os.getenv('COOKIE_SECURE', 'false').lower() == 'true')
    if test_config:
        app.config.update(test_config)

    def now():
        return datetime.now(timezone.utc)

    def db():
        if 'db' not in g:
            g.db = connect()
        return g.db

    @app.teardown_appcontext
    def close_db(error):
        connection = g.pop('db', None)
        if connection:
            connection.close()

    def execute(sql, params=()):
        return db().execute(sql, params)

    def policy():
        values = dict(DEFAULTS)
        for row in execute('SELECT setting_key, setting_value FROM system_setting WHERE setting_key LIKE %s', ('auth.%',)):
            if row['setting_key'] in values:
                try:
                    values[row['setting_key']] = max(1, int(row['setting_value']))
                except (ValueError, TypeError):
                    pass
        return values

    def history(login_id, user_id, result, reason=None):
        execute('INSERT INTO login_history (user_id, input_login_id, client_ip, result, fail_reason) VALUES (%s,%s,%s,%s,%s)',
                (user_id, login_id, request.remote_addr, result, reason))

    def audit(user_id, action, summary):
        execute("INSERT INTO admin_audit_log (user_id, menu, action, target_table, target_id, summary, client_ip) VALUES (%s,'인증 관리',%s,'admin_user',%s,%s,%s)",
                (user_id, action, str(user_id), summary, request.remote_addr))

    def public_user(row):
        return {key: row[key] for key in ('user_id', 'login_id', 'display_name', 'role', 'password_changed_at', 'last_login_at')}

    def fail(message, status=400, code='INVALID_REQUEST'):
        return jsonify(message=message, code=code), status

    def body(fields):
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or any(not isinstance(data.get(field), str) for field in fields):
            return None
        return data

    @app.before_request
    def csrf_guard():
        # 브라우저는 동일 출처 요청에만 사용자 지정 헤더를 보낼 수 있습니다(CORS 미허용).
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and request.headers.get('X-SIEM-Request') != '1':
            return fail('허용되지 않은 요청입니다.', 403, 'CSRF_REJECTED')
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            origin = request.headers.get('Origin')
            if origin and origin.rstrip('/') != request.host_url.rstrip('/'):
                return fail('동일 출처 요청만 허용합니다.', 403, 'CSRF_REJECTED')

    @app.after_request
    def security_headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'same-origin'
        return response

    @app.errorhandler(psycopg.Error)
    def database_error(error):
        # 예외 본문에는 접속 정보가 포함될 수 있으므로 외부에 노출하지 않습니다.
        if 'db' in g:
            g.db.rollback()
        return fail('데이터베이스에 연결하거나 요청을 처리하지 못했습니다. 서버 설정을 확인해 주세요.', 503, 'DATABASE_UNAVAILABLE')

    @app.errorhandler(HTTPException)
    def http_error(error):
        return fail('요청 형식 또는 주소를 확인해 주세요.', error.code)

    def authenticated(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            token = request.cookies.get(COOKIE, '')
            if not token or len(token) > 128:
                return fail('로그인이 필요합니다.', 401, 'UNAUTHENTICATED')
            with db().transaction():
                session = execute('SELECT s.*, u.login_id, u.display_name, u.role, u.is_active, u.password_changed_at, u.last_login_at FROM admin_session s JOIN admin_user u USING (user_id) WHERE token_hash=%s FOR UPDATE OF s', (hash_token(token),)).fetchone()
                if not session or session['revoked_at']:
                    return fail('로그인이 필요합니다.', 401, 'UNAUTHENTICATED')
                current = now()
                idle = timedelta(minutes=policy()['auth.session_idle_min'])
                if not session['is_active'] or session['expires_at'] <= current or session['last_activity_at'] + idle <= current:
                    execute('UPDATE admin_session SET revoked_at=%s WHERE session_id=%s', (current, session['session_id']))
                    history(session['login_id'], session['user_id'], 'EXPIRED')
                    response, status = fail('일정 시간 활동이 없어 세션이 만료되었습니다. 다시 로그인해 주세요.', 401, 'SESSION_EXPIRED')
                    response.delete_cookie(COOKIE, path='/')
                    return response, status
                # 상태 확인 폴링은 활동으로 취급하지 않아 자동 로그아웃을 방해하지 않습니다.
                if request.path not in ('/api/auth/status', '/api/auth/security'):
                    session['last_activity_at'] = current
                    session['expires_at'] = current + idle
                    execute('UPDATE admin_session SET last_activity_at=%s, expires_at=%s WHERE session_id=%s', (current, current + idle, session['session_id']))
                g.user = session
                g.session = session
            return view(*args, **kwargs)
        return wrapped

    @app.get('/api/health')
    def health():
        with db().transaction():
            execute('SELECT 1')
        return jsonify(status='ok', database='connected')

    @app.post('/api/auth/login')
    def login():
        data = body(('login_id', 'password'))
        if not data or not data['login_id'].strip() or len(data['login_id'].strip()) > 50 or not data['password']:
            return fail('아이디와 비밀번호를 입력해 주세요.')
        login_id = data['login_id'].strip()
        with db().transaction():
            user = execute('SELECT * FROM admin_user WHERE login_id=%s FOR UPDATE', (login_id,)).fetchone()
            settings = policy()
            current = now()
            if not user:
                check_password(data['password'], DUMMY_HASH)
                history(login_id, None, 'FAIL', 'NO_USER')
                return fail('아이디 또는 비밀번호가 올바르지 않습니다.', 401, 'BAD_CREDENTIALS')
            if not user['is_active']:
                history(login_id, user['user_id'], 'FAIL', 'INACTIVE')
                return fail('비활성 계정입니다. 관리자에게 문의해 주세요.', 403, 'INACTIVE')
            if user['locked_until'] and user['locked_until'] > current:
                history(login_id, user['user_id'], 'LOCKED', 'ACCOUNT_LOCKED')
                return fail('로그인 시도가 제한된 계정입니다. 잠금 해제 후 다시 시도해 주세요.', 423, 'ACCOUNT_LOCKED')
            failed_count = 0 if user['locked_until'] else user['failed_login_count']
            if not check_password(data['password'], user['password_hash']):
                failed_count += 1
                locked = failed_count >= settings['auth.lock_fail_count']
                until = current + timedelta(minutes=settings['auth.lock_minutes']) if locked else None
                execute('UPDATE admin_user SET failed_login_count=%s, locked_until=%s, updated_at=%s WHERE user_id=%s', (failed_count, until, current, user['user_id']))
                history(login_id, user['user_id'], 'LOCKED' if locked else 'FAIL', 'BAD_PASSWORD')
                if locked:
                    audit(user['user_id'], 'LOCK', '연속 로그인 실패에 따른 계정 일시 잠금')
                    return fail(f"연속 인증 실패로 {settings['auth.lock_minutes']}분간 로그인이 제한됩니다.", 423, 'ACCOUNT_LOCKED')
                return fail('아이디 또는 비밀번호가 올바르지 않습니다.', 401, 'BAD_CREDENTIALS')
            execute('UPDATE admin_user SET failed_login_count=0, locked_until=NULL, last_login_at=%s, updated_at=%s WHERE user_id=%s', (current, current, user['user_id']))
            # 브라우저의 기존 세션을 회수하고 매번 새 토큰을 발급합니다.
            previous = request.cookies.get(COOKIE, '')
            if previous:
                execute('UPDATE admin_session SET revoked_at=%s WHERE token_hash=%s AND revoked_at IS NULL', (current, hash_token(previous)))
            token = new_token()
            expires = current + timedelta(minutes=settings['auth.session_idle_min'])
            execute('INSERT INTO admin_session (token_hash,user_id,client_ip,user_agent,created_at,last_activity_at,expires_at) VALUES (%s,%s,%s,%s,%s,%s,%s)',
                    (hash_token(token), user['user_id'], request.remote_addr, request.user_agent.string[:500], current, current, expires))
            history(login_id, user['user_id'], 'SUCCESS')
            user['last_login_at'] = current
            response = jsonify(user=public_user(user), expires_at=expires.isoformat(), policy=settings)
            response.set_cookie(COOKIE, token, httponly=True, secure=app.config['COOKIE_SECURE'], samesite='Lax', path='/')
            return response

    @app.get('/api/auth/me')
    @app.get('/api/auth/status')
    @authenticated
    def me():
        with db().transaction():
            settings = policy()
        return jsonify(user=public_user(g.user), expires_at=g.session['expires_at'].isoformat(), policy=settings)

    @app.post('/api/auth/activity')
    @authenticated
    def activity():
        return jsonify(expires_at=g.session['expires_at'].isoformat())

    @app.post('/api/auth/logout')
    @authenticated
    def logout():
        with db().transaction():
            execute('UPDATE admin_session SET revoked_at=%s WHERE session_id=%s', (now(), g.session['session_id']))
            history(g.user['login_id'], g.user['user_id'], 'LOGOUT')
        response = jsonify(message='로그아웃되었습니다.')
        response.delete_cookie(COOKIE, path='/')
        return response

    @app.post('/api/auth/password')
    @authenticated
    def password():
        data = body(('current_password', 'new_password', 'confirm_password'))
        if not data:
            return fail('현재 비밀번호와 새 비밀번호, 확인을 입력해 주세요.')
        with db().transaction():
            # 로그인과 같은 사용자→세션 순서로 잠금하여 동시 변경을 직렬화합니다.
            user = execute('SELECT * FROM admin_user WHERE user_id=%s FOR UPDATE', (g.user['user_id'],)).fetchone()
            session = execute('SELECT revoked_at FROM admin_session WHERE session_id=%s FOR UPDATE', (g.session['session_id'],)).fetchone()
            if session['revoked_at']:
                return fail('세션이 만료되었습니다. 다시 로그인해 주세요.', 401, 'SESSION_EXPIRED')
            if not check_password(data['current_password'], user['password_hash']):
                return fail('현재 비밀번호가 올바르지 않습니다.', 400, 'WRONG_CURRENT_PASSWORD')
            if data['new_password'] != data['confirm_password']:
                return fail('새 비밀번호와 확인이 일치하지 않습니다.')
            errors = password_errors(data['new_password'], policy()['auth.password_min_length'])
            if errors:
                return fail(' '.join(errors), 400, 'PASSWORD_POLICY')
            if check_password(data['new_password'], user['password_hash']):
                return fail('현재 비밀번호와 다른 비밀번호를 사용해 주세요.')
            hashed = bcrypt.hashpw(data['new_password'].encode(), bcrypt.gensalt(rounds=12)).decode()
            execute('UPDATE admin_user SET password_hash=%s,password_changed_at=%s,updated_at=%s WHERE user_id=%s', (hashed, now(), now(), user['user_id']))
            execute('UPDATE admin_session SET revoked_at=%s WHERE user_id=%s AND revoked_at IS NULL', (now(), user['user_id']))
            audit(user['user_id'], 'PASSWORD_CHANGE', '본인 비밀번호 변경 및 모든 세션 무효화')
        response = jsonify(message='비밀번호가 변경되었습니다. 새 비밀번호로 다시 로그인해 주세요.')
        response.delete_cookie(COOKIE, path='/')
        return response

    @app.get('/api/auth/history')
    @authenticated
    def auth_history():
        with db().transaction():
            # 일반 사용자는 본인 이력, 관리자는 전체 인증 이력을 확인합니다.
            where = '' if g.user['role'] == 'ADMIN' else 'WHERE user_id=%s'
            params = () if g.user['role'] == 'ADMIN' else (g.user['user_id'],)
            rows = execute(f'SELECT history_id,input_login_id,client_ip::text,result,fail_reason,created_at FROM login_history {where} ORDER BY created_at DESC,history_id DESC LIMIT 100', params).fetchall()
        return jsonify(items=rows)

    @app.get('/api/auth/security')
    @authenticated
    def auth_security():
        login_id = request.args.get('login_id', g.user['login_id']).strip()
        if login_id != g.user['login_id'] and g.user['role'] != 'ADMIN':
            return fail('다른 계정은 관리자만 조회할 수 있습니다.', 403, 'FORBIDDEN')
        with db().transaction():
            account = execute('SELECT user_id,login_id,display_name,role,is_active,failed_login_count,locked_until,password_changed_at,last_login_at,password_hash FROM admin_user WHERE login_id=%s', (login_id,)).fetchone()
            if not account:
                return fail('계정을 찾을 수 없습니다.', 404, 'NOT_FOUND')
            stored = account.pop('password_hash')
            match = re.fullmatch(r'\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}', stored)
            current = now()
            account['is_locked'] = bool(account['locked_until'] and account['locked_until'] > current)
            settings = policy()
            session = {key: g.session[key] for key in ('created_at', 'last_activity_at', 'expires_at', 'revoked_at')}
            session['idle_deadline'] = min(g.session['expires_at'], g.session['last_activity_at'] + timedelta(minutes=settings['auth.session_idle_min']))
            events = execute('SELECT result,fail_reason,created_at,client_ip::text FROM login_history WHERE user_id=%s ORDER BY created_at DESC,history_id DESC LIMIT 20', (account['user_id'],)).fetchall()
            audits = execute("SELECT action,summary,created_at FROM admin_audit_log WHERE user_id=%s AND action IN ('LOCK','PASSWORD_CHANGE') ORDER BY created_at DESC,audit_id DESC LIMIT 20", (account['user_id'],)).fetchall()
        return jsonify(account=account, policy=settings, session=session, server_time=current.isoformat(),
                       password_storage={'algorithm': 'bcrypt' if match else '확인 필요', 'cost': int(match[1]) if match else None,
                                         'salt_included': bool(match), 'format_valid': bool(match),
                                         'verification': '로그인·변경 시 bcrypt.checkpw로 검증', 'max_bytes': 72},
                       events=events, audits=audits)

    @app.get('/api/dashboard')
    @authenticated
    def dashboard():
        with db().transaction():
            counts = execute("SELECT (SELECT count(*) FROM raw_log) AS logs, (SELECT count(*) FROM threat_event) AS threats, (SELECT count(*) FROM alert WHERE status='NEW') AS new_alerts, (SELECT count(*) FROM collect_target WHERE deleted_at IS NULL AND is_active) AS targets").fetchone()
            alerts = execute('SELECT a.alert_no,a.title,a.severity,a.status,a.created_at,t.source_ip::text FROM alert a JOIN threat_event t USING(threat_id) ORDER BY a.created_at DESC LIMIT 8').fetchall()
            severities = execute('SELECT severity,count(*) AS count FROM alert GROUP BY severity').fetchall()
            services = execute('SELECT name,status,message,last_heartbeat_at FROM service_status ORDER BY service_code').fetchall()
            period = execute('SELECT min(received_at) AS start,max(received_at) AS end FROM raw_log').fetchone()
        return jsonify(counts=counts, alerts=alerts, severities=severities, services=services, period=period)

    return app


app = create_app()

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.getenv('BACKEND_PORT', '5000')), debug=False)

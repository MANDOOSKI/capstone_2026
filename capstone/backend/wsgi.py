"""운영 WSGI 진입점: gunicorn wsgi:app (작업 디렉터리 = backend).

개발 서버는 그대로 python run.py. 앱 생성(create_app)은 run.py 한 곳에만 둔다.
gunicorn은 127.0.0.1에만 열리고 앞단 nginx가 X-Forwarded-For를 $remote_addr로 덮어쓰므로
프록시 1단만 신뢰한다(로그인·감사 이력의 클라이언트 IP).
"""
from werkzeug.middleware.proxy_fix import ProxyFix

from run import app

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

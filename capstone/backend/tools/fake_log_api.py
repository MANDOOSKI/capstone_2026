"""테스트용 가짜 로그 REST API (수집 방식 REST_API 시연).

  .venv/bin/python tools/fake_log_api.py --port 18080 --token abc123
  → 수집 대상: api_url=http://127.0.0.1:18080/logs, api_credential_ref=COLLECT_TOKEN_FAKE_API, collect_cron='* * * * *'
    .env 에 COLLECT_TOKEN_FAKE_API=abc123 (이름은 REST_TOKEN_PREFIX 로 시작해야 함)

GET /logs?since=<ISO8601> → since 보다 뒤에 생긴 항목만 JSON 배열로 돌려준다 (증분 수집).
--interval 초마다 새 항목이 하나씩 생긴다. Authorization: Bearer <token> 이 다르면 401.
"""
import argparse
import json
import random
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

items = []
lock = threading.Lock()


def make_item():
    now = datetime.now(timezone.utc)
    return {
        'timestamp': now.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
        'host': 'app-01',
        'event': random.choice(['login_failed', 'login_success', 'http_403']),
        'user': random.choice(['admin', 'deploy', 'guest']),
        'src_ip': f'198.51.100.{random.randint(1, 254)}',
        'message': '테스트 이벤트',
    }, now


def parse_since(s):
    t = datetime.fromisoformat(s.replace('Z', '+00:00'))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def make_handler(token):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlsplit(self.path)
            if url.path != '/logs':
                return self._send(404, {'error': 'not found'})
            if self.headers.get('Authorization') != f'Bearer {token}':
                return self._send(401, {'error': 'unauthorized'})
            since = parse_qs(url.query).get('since', [None])[0]
            try:
                t = None if since is None else parse_since(since)
            except ValueError:
                return self._send(400, {'error': 'since 형식 오류'})
            with lock:
                out = [it for it, at in items if t is None or at > t]
            self._send(200, out)

        def _send(self, code, body):
            data = json.dumps(body, ensure_ascii=False).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return Handler


def main():
    p = argparse.ArgumentParser(description='가짜 로그 REST API')
    p.add_argument('--bind', default='127.0.0.1')
    p.add_argument('--port', type=int, default=18080)
    p.add_argument('--token', required=True)
    p.add_argument('--seed', type=int, default=3, help='시작할 때 만들어 둘 항목 수')
    p.add_argument('--interval', type=float, default=5, help='새 항목이 생기는 주기(초)')
    a = p.parse_args()

    with lock:
        items.extend(make_item() for _ in range(a.seed))

    def grow():
        while True:
            time.sleep(a.interval)
            with lock:
                items.append(make_item())
    threading.Thread(target=grow, daemon=True).start()

    print(f'가짜 로그 API: http://{a.bind}:{a.port}/logs (Bearer 토큰 필요)')
    ThreadingHTTPServer((a.bind, a.port), make_handler(a.token)).serve_forever()


if __name__ == '__main__':
    main()

"""REST API 수집 (No 40). 가짜 서버는 테스트 안에서 127.0.0.1 임의 포트로 띄운다."""
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from collector.sources import collect_rest
from collector.store import Stats
from config import Config
from conftest import do_login, mk_target, uniq_ip
from tools import fake_log_api

PREFIX = Config.REST_TOKEN_PREFIX    # 접두사는 config 에서 (하드코딩 금지)
TOKEN_ENV = PREFIX + 'T_REST_TOKEN'


def serve(handler):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, f'http://127.0.0.1:{srv.server_address[1]}'


@pytest.fixture
def fake_api(monkeypatch):
    token = 'tok-' + uuid.uuid4().hex
    monkeypatch.setenv(TOKEN_ENV, token)
    saved = list(fake_log_api.items)
    fake_log_api.items.clear()
    fake_log_api.items.extend(fake_log_api.make_item() for _ in range(3))
    srv, base = serve(fake_log_api.make_handler(token))
    yield base, token
    srv.shutdown()
    srv.server_close()
    fake_log_api.items[:] = saved


HITS = []
HOSTS = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        HITS.append((self.path, self.headers.get('Authorization')))
        HOSTS.append(self.headers.get('Host'))
        p = self.path.split('?')[0]
        if p == '/ok':
            return self.send_json(200, [{'k': uuid.uuid4().hex}])
        if p == '/fixed':
            return self.send_json(200, [{'k': 'fixed'}, {'k': 'fixed'}])
        if p == '/html':
            return self.send_raw(200, 'text/html', b'<html>not json</html>')
        if p == '/dict':
            return self.send_json(200, {'a': 1})
        if p == '/redir':
            self.send_response(302)
            self.send_header('Location', '/ok')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return None
        return self.send_json(404, {'error': 'nf'})

    def send_json(self, code, body):
        self.send_raw(code, 'application/json', json.dumps(body).encode())

    def send_raw(self, code, ctype, data):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def plain_api():
    HITS.clear()
    HOSTS.clear()
    srv, base = serve(Handler)
    yield base
    srv.shutdown()
    srv.server_close()


def rest_target(db, url, ref=None):
    t = mk_target(db, method='REST_API', api_url=url, api_credential_ref=ref, collect_cron='* * * * *')
    return t | {'api_url': url, 'api_credential_ref': ref}


def run_once(cfg, t):
    stats = Stats()
    collect_rest(cfg, t, stats)
    return stats


def last_job(db, tid):
    return db.execute('SELECT * FROM collect_job WHERE target_id=%s ORDER BY job_id DESC LIMIT 1', (tid,)).fetchone()


# ───────── 성공 · 증분 ─────────

def test_rest_success_count_and_incremental(cfg, db, fake_api):  # No 40
    base, _ = fake_api
    t = rest_target(db, base + '/logs', TOKEN_ENV)
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'SUCCESS' and j['collected_count'] == 3 and j['duplicate_count'] == 0
    assert j['collect_method'] == 'REST_API' and j['trigger_type'] == 'AUTO' and j['finished_at']
    assert db.execute('SELECT count(*) AS n FROM raw_log WHERE target_id=%s AND job_id=%s',
                      (t['target_id'], j['job_id'])).fetchone()['n'] == 3
    assert db.execute('SELECT last_collected_at FROM collect_target WHERE target_id=%s',
                      (t['target_id'],)).fetchone()['last_collected_at'] is not None
    fake_log_api.items.append(fake_log_api.make_item())   # 새 항목 1개
    run_once(cfg, t)
    j2 = last_job(db, t['target_id'])
    assert j2['job_id'] != j['job_id'] and j2['status'] == 'SUCCESS' and j2['collected_count'] == 1


# ───────── 인증 · 오류 ─────────

def test_rest_missing_credential_env(cfg, db, fake_api):  # No 40
    base, _ = fake_api
    t = rest_target(db, base + '/logs', PREFIX + 'NO_SUCH_ENV_' + uuid.uuid4().hex[:6].upper())
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == '인증 정보 없음'


def test_rest_wrong_token_401(cfg, db, fake_api, monkeypatch):
    base, _ = fake_api
    monkeypatch.setenv(PREFIX + 'T_REST_BAD', 'wrong')
    t = rest_target(db, base + '/logs', PREFIX + 'T_REST_BAD')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and '401' in j['error_message']


def test_rest_no_credential_ref_sends_no_auth(cfg, db, fake_api):
    base, _ = fake_api
    t = rest_target(db, base + '/logs', None)
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and '401' in j['error_message']


def test_rest_404(cfg, db, plain_api):
    t = rest_target(db, plain_api + '/missing')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and '404' in j['error_message']


@pytest.mark.parametrize('path', ['/html', '/dict'])
def test_rest_not_json_array(cfg, db, plain_api, path):
    t = rest_target(db, plain_api + path)
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == 'JSON 형식 아님'


def test_rest_redirect_refused(cfg, db, plain_api):
    t = rest_target(db, plain_api + '/redir')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL'
    assert [p for p, _ in HITS] == ['/redir']      # /ok 로 따라가지 않음


@pytest.mark.parametrize('url', ['ftp://127.0.0.1/x', 'file:///etc/passwd', 'gopher://127.0.0.1/'])
def test_rest_non_http_scheme_refused(cfg, db, url):
    t = rest_target(db, url)
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == 'URL 오류'


def test_rest_config_key_credential_not_sent(cfg, db, plain_api):
    t = rest_target(db, plain_api + '/ok', 'DB_PASSWORD')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == '인증 참조 이름 형식 오류'
    assert HITS == []                                # 요청 자체를 보내지 않음
    assert cfg['DB_PASSWORD'] not in (j['error_message'] or '')


def test_rest_connection_refused(cfg, db):
    t = rest_target(db, 'http://127.0.0.1:1/x')
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['status'] == 'FAIL'


# ───────── 등록 검증 API · cron 미리보기 ─────────

def _post(client, **kw):
    body = {'name': 't-' + uuid.uuid4().hex[:8], 'ip_address': uniq_ip(), 'log_type_code': 'AUTH',
            'collect_method': 'REST_API', 'api_url': 'http://127.0.0.1:18080/logs',
            'collect_cron': '*/5 * * * *'} | kw
    return client.post('/api/collect-targets', json=body)


def test_register_rest_validation(logged):  # No 26-30
    client, _ = logged
    assert _post(client).status_code == 201
    assert _post(client, api_url=None).status_code == 400
    assert _post(client, api_url='ftp://x/y').status_code == 400
    assert _post(client, api_url='javascript:alert(1)').status_code == 400
    assert _post(client, collect_cron=None).status_code == 400
    assert _post(client, collect_cron='').status_code == 400
    assert _post(client, collect_cron='not cron').status_code == 400
    assert _post(client, collect_cron='* * * *').status_code == 400
    assert _post(client, collect_cron='*/5 * * * *' + ' *' * 30).status_code == 400   # 50자 초과


def test_cron_preview(logged):
    client, _ = logged
    r = client.get('/api/collect/cron-preview', query_string={'expr': '*/5 * * * *'})
    assert r.status_code == 200 and len(r.json['next']) == 3
    assert r.json['next'] == sorted(r.json['next'])
    assert client.get('/api/collect/cron-preview', query_string={'expr': 'bad'}).status_code == 400
    assert client.get('/api/collect/cron-preview').status_code == 400
    assert client.get('/api/collect/cron-preview', query_string={'expr': 'x' * 60}).status_code == 400


def test_cron_preview_requires_login(client):
    assert client.get('/api/collect/cron-preview', query_string={'expr': '* * * * *'}).status_code == 401

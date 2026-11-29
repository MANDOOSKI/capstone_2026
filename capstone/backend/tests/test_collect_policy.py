"""사용자 결정 반영분: Q14(Syslog 중복 미적용) · Q15(수집 대상 ADMIN 전용) · Q16(REST SSRF 차단)."""
import socket
import threading
import uuid
from http.server import BaseHTTPRequestHandler

import pytest
from flask import g

import collector.sources as src
from collector import netpolicy
from collector.netpolicy import ip_allowed, parse_allowlist
from conftest import do_login, mk_target, uniq_ip
from services.common import ApiError, require_admin
from test_collect_api import drain, file_target, job_of, up, uniq, uploads  # noqa: F401
from test_collect_rest import (HITS, HOSTS, _post, last_job, plain_api, rest_target, run_once,  # noqa: F401
                               serve)


# ───────── Q14: 업로드 중복 제외 / REST 중복 제외 ─────────

def test_upload_dedups_lines_within_file(logged, db, cfg, uploads):  # noqa: F811
    client, _ = logged
    t = file_target(db)
    a, b = uniq(b'a-'), uniq(b'b-')
    r = up(client, t['target_id'], b'\n'.join([a, b, a, a, b]))
    assert r.status_code == 202
    drain(cfg)
    j = job_of(db, r.json['job_id'])
    assert (j['status'], j['collected_count'], j['duplicate_count']) == ('SUCCESS', 2, 3)
    assert db.execute('SELECT count(*) AS n FROM raw_log WHERE job_id=%s', (j['job_id'],)).fetchone()['n'] == 2


def test_rest_dedups_within_window(cfg, db, plain_api):  # noqa: F811
    t = rest_target(db, plain_api + '/fixed')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert (j['status'], j['collected_count'], j['duplicate_count']) == ('SUCCESS', 1, 1)
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert (j['status'], j['collected_count'], j['duplicate_count']) == ('SUCCESS', 0, 2)


# ───────── Q15: 수집 대상 쓰기는 ADMIN 전용 ─────────

def _body(**kw):
    return {'name': 't-' + uuid.uuid4().hex[:8], 'ip_address': uniq_ip(), 'log_type_code': 'AUTH',
            'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'} | kw


def test_target_writes_admin_only(app, mk_user, db):
    t = mk_target(db)
    for role in ('ANALYST', 'VIEWER'):
        c = app.test_client()
        do_login(c, mk_user(role))
        assert c.post('/api/collect-targets', json=_body()).status_code == 403, role
        assert c.put(f"/api/collect-targets/{t['target_id']}", json=_body()).status_code == 403, role
        assert c.delete(f"/api/collect-targets/{t['target_id']}").status_code == 403, role
        assert db.execute('SELECT deleted_at FROM collect_target WHERE target_id=%s',
                          (t['target_id'],)).fetchone()['deleted_at'] is None
    adm = app.test_client()
    do_login(adm, mk_user('ADMIN'))
    r = adm.post('/api/collect-targets', json=_body())
    assert r.status_code == 201
    tid = r.json['target_id']
    assert adm.put(f'/api/collect-targets/{tid}', json=_body(name=r.json['name'], ip_address=r.json['ip_address'])
                   ).status_code == 200
    assert adm.delete(f'/api/collect-targets/{tid}').status_code == 204


def test_target_writes_unauthenticated_401(client, db):
    t = mk_target(db)
    assert client.post('/api/collect-targets', json=_body()).status_code == 401
    assert client.delete(f"/api/collect-targets/{t['target_id']}").status_code == 401


def test_upload_roles(app, mk_user, db, uploads):  # noqa: F811
    t = file_target(db)
    an, vw = app.test_client(), app.test_client()
    do_login(an, mk_user('ANALYST'))
    do_login(vw, mk_user('VIEWER'))
    assert up(an, t['target_id'], uniq()).status_code == 202
    assert up(vw, t['target_id'], uniq()).status_code == 403


@pytest.mark.parametrize('role', ['ADMIN', 'ANALYST', 'VIEWER'])
def test_reads_allowed_for_all_roles(app, mk_user, role):
    c = app.test_client()
    do_login(c, mk_user(role))
    for p in ('/api/collect-targets', '/api/log-types', '/api/collect/status', '/api/collect/jobs',
              '/api/collect/stats', '/api/collect/errors'):
        assert c.get(p).status_code == 200, (role, p)


def test_require_admin_unit(app, db):
    with app.test_request_context('/api/x'):
        g.auth_user = None
        with pytest.raises(ApiError) as e:
            require_admin(db)
        assert e.value.status == 401
    for role, status in (('ANALYST', 403), ('VIEWER', 403), ('SUPERUSER', 403), (None, 403), ('admin', 403)):
        with app.test_request_context('/api/x'):
            g.auth_user = {'user_id': 1, 'role': role}
            with pytest.raises(ApiError) as e:
                require_admin(db)
            assert e.value.status == status, role
    with app.test_request_context('/api/x'):
        g.auth_user = {'user_id': 1, 'role': 'ADMIN'}
        require_admin(db)


# ───────── Q16: netpolicy 순수 함수 ─────────

@pytest.mark.parametrize('ip', ['127.0.0.1', '127.255.0.9', '::1', '::ffff:10.0.0.1', '::ffff:127.0.0.1',
                                '169.254.169.254', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1',
                                '224.0.0.1', '0.0.0.0', 'fe80::1', 'fc00::1', 'fe80::1%eth0', '240.0.0.1'])
def test_internal_addresses_blocked(ip):
    ok, reason = ip_allowed(ip, 80, [])
    assert ok is False and reason


@pytest.mark.parametrize('ip', ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '::ffff:8.8.8.8'])
def test_public_addresses_allowed(ip):
    assert ip_allowed(ip, 443, []) == (True, None)


def test_ip_allowed_bad_ip():
    ok, reason = ip_allowed('not-an-ip', 80, [])
    assert ok is False and reason


def test_allowlist_hostport_and_port_mismatch():
    entries, errors = parse_allowlist('127.0.0.1:18080')
    assert errors == []
    assert ip_allowed('127.0.0.1', 18080, entries)[0] is True
    assert ip_allowed('127.0.0.1', 18081, entries)[0] is False
    assert ip_allowed('127.0.0.2', 18080, entries)[0] is False


def test_allowlist_cidr_any_port():
    entries, errors = parse_allowlist('10.20.0.0/16')
    assert errors == []
    assert ip_allowed('10.20.5.6', 1, entries)[0] is True and ip_allowed('10.20.5.6', 65535, entries)[0] is True
    assert ip_allowed('10.21.0.1', 80, entries)[0] is False
    assert ip_allowed('192.168.0.1', 80, entries)[0] is False


def test_allowlist_ipv6_brackets():
    entries, errors = parse_allowlist('[::1]:18080, [fd00::/8]:1')
    assert ip_allowed('::1', 18080, entries)[0] is True
    assert ip_allowed('::1', 80, entries)[0] is False
    entries, errors = parse_allowlist('fd00::/8')
    assert errors == [] and ip_allowed('fd12::1', 80, entries)[0] is True
    assert ip_allowed('10.0.0.1', 80, entries)[0] is False        # IP 버전이 다르면 포함 안 됨


def test_allowlist_mapped_ipv6_matches_ipv4_entry():
    entries, _ = parse_allowlist('10.0.0.5:80')
    assert ip_allowed('::ffff:10.0.0.5', 80, entries)[0] is True


@pytest.mark.parametrize('bad', ['127.0.0.1', '127.0.0.1:0', '127.0.0.1:70000', '127.0.0.1:abc', 'localhost:80',
                                 '::1:80', '[::1]', '10.0.0.0/99', 'garbage'])
def test_allowlist_bad_entries_reported(bad):
    entries, errors = parse_allowlist(f'8.8.8.8:80, {bad}, ')
    assert errors == [bad]
    assert len(entries) == 1


def test_allowlist_empty():
    assert parse_allowlist('') == ([], [])
    assert parse_allowlist(None) == ([], [])
    assert parse_allowlist(' , ,') == ([], [])


# ───────── Q16: 수집기 ─────────

def block_all(monkeypatch):
    monkeypatch.setattr(src, '_allow', [])


def test_collector_blocks_internal_without_request(cfg, db, plain_api, monkeypatch):  # noqa: F811
    block_all(monkeypatch)
    t = rest_target(db, plain_api + '/ok')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == '내부 주소 차단'
    assert '127.0.0.1' in j['error_message']
    assert HITS == []


def test_collector_allows_when_listed(cfg, db, plain_api, monkeypatch):  # noqa: F811
    host_port = plain_api.split('//')[1]
    monkeypatch.setattr(src, '_allow', parse_allowlist(host_port)[0])    # 정확히 IP:포트
    t = rest_target(db, plain_api + '/ok')
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['status'] == 'SUCCESS'
    # 같은 IP 라도 다른 포트면 차단
    monkeypatch.setattr(src, '_allow', parse_allowlist('127.0.0.1:1')[0])
    HITS.clear()
    t2 = rest_target(db, plain_api + '/ok')
    run_once(cfg, t2)
    assert last_job(db, t2['target_id'])['error_cause'] == '내부 주소 차단' and HITS == []


def test_collector_loads_allowlist_from_config_once(cfg, db, plain_api, monkeypatch):  # noqa: F811
    from config import Config
    host_port = plain_api.split('//')[1]
    monkeypatch.setattr(src, '_allow', None)                              # 캐시 초기화
    monkeypatch.setattr(Config, 'REST_ALLOWED_PRIVATE', host_port)
    t = rest_target(db, plain_api + '/ok')
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['status'] == 'SUCCESS'
    monkeypatch.setattr(Config, 'REST_ALLOWED_PRIVATE', '')              # 이미 캐시됨 -> 계속 허용 (처음 한 번 파싱)
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['status'] == 'SUCCESS'
    monkeypatch.setattr(src, '_allow', None)
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['error_cause'] == '내부 주소 차단'


def test_collector_localhost_name_blocked_by_resolved_ip(cfg, db, plain_api, monkeypatch):  # noqa: F811
    block_all(monkeypatch)
    port = plain_api.rsplit(':', 1)[1]
    t = rest_target(db, f'http://localhost:{port}/ok')
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == '내부 주소 차단'
    assert HITS == []


def _fake_dns(monkeypatch, mapping):
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        if host in mapping:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, port)) for ip in mapping[host]]
        return real(host, port, *a, **kw)
    monkeypatch.setattr(netpolicy.socket, 'getaddrinfo', fake)


def test_collector_resolved_ip_used_and_host_header_kept(cfg, db, plain_api, monkeypatch):  # noqa: F811
    port = plain_api.rsplit(':', 1)[1]
    _fake_dns(monkeypatch, {'logs.rebind.test': ['127.0.0.1']})
    monkeypatch.setattr(src, '_allow', parse_allowlist('127.0.0.0/8')[0])
    t = rest_target(db, f'http://logs.rebind.test:{port}/ok')
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['status'] == 'SUCCESS'
    assert HOSTS == [f'logs.rebind.test:{port}']             # Host 헤더는 원래 이름


def test_collector_dns_rebinding_any_internal_ip_blocks(cfg, db, plain_api, monkeypatch):  # noqa: F811
    port = plain_api.rsplit(':', 1)[1]
    _fake_dns(monkeypatch, {'mixed.rebind.test': ['8.8.8.8', '127.0.0.1']})   # 공인 + 내부 섞임
    block_all(monkeypatch)
    t = rest_target(db, f'http://mixed.rebind.test:{port}/ok')
    run_once(cfg, t)
    assert last_job(db, t['target_id'])['error_cause'] == '내부 주소 차단' and HITS == []


def test_collector_ignores_env_proxy(cfg, db, plain_api, monkeypatch):  # noqa: F811
    proxy_hits = []

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            proxy_hits.append(self.path)
            self.send_response(502)
            self.send_header('Content-Length', '0')
            self.end_headers()
    psrv, pbase = serve(Proxy)
    try:
        for k in ('HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy'):
            monkeypatch.setenv(k, pbase)
        monkeypatch.delenv('NO_PROXY', raising=False)
        monkeypatch.delenv('no_proxy', raising=False)
        t = rest_target(db, plain_api + '/ok')
        run_once(cfg, t)
    finally:
        psrv.shutdown()
        psrv.server_close()
    assert last_job(db, t['target_id'])['status'] == 'SUCCESS'
    assert proxy_hits == [] and [p for p, _ in HITS] == ['/ok']


# ───────── Q16: 웹 등록 ─────────

def _set_allow(app, monkeypatch, value):
    monkeypatch.setitem(app.config, 'REST_ALLOWED_PRIVATE', value)


@pytest.mark.parametrize('url', ['http://127.0.0.1/x', 'http://10.0.0.5/x', 'http://169.254.169.254/latest/meta-data',
                                 'http://[::1]:8080/x', 'http://192.168.0.1:8080/x', 'https://172.16.0.1/x',
                                 'http://0.0.0.0/x'])
def test_web_internal_ip_literal_400(logged, app, monkeypatch, url):
    client, _ = logged
    _set_allow(app, monkeypatch, '')
    r = _post(client, api_url=url)
    assert r.status_code == 400 and 'REST_ALLOWED_PRIVATE' in r.json['error']


def test_web_allowlisted_and_public_and_domain_201(logged, app, monkeypatch):
    client, _ = logged
    _set_allow(app, monkeypatch, '10.0.0.5:8080, [::1]:8081, 192.168.0.0/16')
    for url in ('http://10.0.0.5:8080/x', 'http://[::1]:8081/x', 'http://192.168.9.9/x', 'https://192.168.9.9:9443/x',
                'http://8.8.8.8/x', 'https://logs.internal.example.invalid/x', 'http://localhost:8080/x'):
        assert _post(client, api_url=url).status_code == 201, url
    assert _post(client, api_url='http://10.0.0.5:9999/x').status_code == 400        # 포트 다름
    assert _post(client, api_url='http://10.0.0.6:8080/x').status_code == 400        # IP 다름


def test_web_default_ports_by_scheme(logged, app, monkeypatch):
    client, _ = logged
    _set_allow(app, monkeypatch, '10.0.0.7:80')
    assert _post(client, api_url='http://10.0.0.7/x').status_code == 201             # http -> 80
    assert _post(client, api_url='https://10.0.0.7/x').status_code == 400            # https -> 443
    _set_allow(app, monkeypatch, '10.0.0.7:443')
    assert _post(client, api_url='https://10.0.0.7/x').status_code == 201
    assert _post(client, api_url='http://10.0.0.7/x').status_code == 400


def test_web_domain_not_resolved(logged, app, monkeypatch):
    client, _ = logged
    _set_allow(app, monkeypatch, '')
    calls = []
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: (calls.append(a[0]), real(*a, **k))[1])
    assert _post(client, api_url='http://no-dns-lookup.example.invalid/x').status_code == 201
    assert 'no-dns-lookup.example.invalid' not in calls

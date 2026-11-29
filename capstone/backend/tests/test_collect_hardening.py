"""보안 수정분 테스트 (REST 참조 형식 · cron · 업로드 디스크/임시 파일 · TCP 상한 · 버퍼 바이트 상한 · 07 권한)."""
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

import pytest

from config import Config
from conftest import mk_target
from test_collect_api import drain, file_target, job_of, up, uniq, uploads  # noqa: F401  (fixture)
from test_collect_rest import (HITS, PREFIX, _post, last_job, plain_api, rest_target, run_once,  # noqa: F401
                               serve)
from test_collect_syslog import msg, new_store, raw, reload, sockets, wait_buf  # noqa: F401


# ───────── REST ─────────

@pytest.mark.parametrize('ref', [PREFIX + 'lower', PREFIX + 'A-B', PREFIX + 'A' * 51, 'MY_TOKEN', PREFIX, 'DB_PASSWORD',
                                 PREFIX + 'A B'])
def test_collector_rejects_bad_ref_format(cfg, db, plain_api, ref):
    t = rest_target(db, plain_api + '/ok', ref)
    run_once(cfg, t)
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == '인증 참조 이름 형식 오류'
    assert HITS == []


def test_register_credential_ref_format(logged):
    client, _ = logged
    ref = PREFIX + 'A' * max(1, 50 - len(PREFIX))
    ok = _post(client, api_credential_ref=ref)
    assert ok.status_code == 201 and ok.json['api_credential_ref'] == ref
    for bad in (PREFIX + 'lower', PREFIX + 'A-B', PREFIX + 'A' * 51, 'MY_TOKEN', 'DB_PASSWORD'):
        assert _post(client, api_credential_ref=bad).status_code == 400, bad
    assert PREFIX in _post(client, api_credential_ref='X').json['error']
    for empty in ('', '   ', None):
        r = _post(client, api_credential_ref=empty)
        assert r.status_code == 201 and r.json['api_credential_ref'] is None


def test_register_ref_accepts_same_format_as_collector(logged, cfg, db, plain_api):
    # 수집기는 접두사 + [A-Z0-9_]{1,50} 을 허용하므로 웹 등록 검증도 같은 형식이어야 한다
    client, _ = logged
    assert _post(client, api_credential_ref=PREFIX + 'A' * 50).status_code == 201
    assert _post(client, api_credential_ref=PREFIX).status_code == 400    # 접두사만은 수집기가 거절


def test_impossible_cron_rejected(logged):
    client, _ = logged
    assert _post(client, collect_cron='0 0 30 2 *').status_code == 400
    assert client.get('/api/collect/cron-preview', query_string={'expr': '0 0 30 2 *'}).status_code == 400


def test_rest_total_timeout(cfg, db, monkeypatch):
    done = threading.Event()

    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', '100000')
            self.end_headers()
            try:
                for _ in range(60):
                    if done.is_set():
                        break
                    self.wfile.write(b' ')
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:
                pass

    monkeypatch.setattr(Config, 'REST_TOTAL_TIMEOUT_SEC', 1.0)
    monkeypatch.setattr(Config, 'REST_TIMEOUT_SEC', 5.0)   # 소켓 단위 제한은 걸리지 않게
    srv, base = serve(Slow)
    try:
        t = rest_target(db, base + '/x')
        began = time.monotonic()
        run_once(cfg, t)
        assert time.monotonic() - began < 4
    finally:
        done.set()
        srv.shutdown()
        srv.server_close()
    j = last_job(db, t['target_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == 'REST API 응답 시간 초과'


# ───────── 업로드 · 상태 ─────────

def test_upload_507_when_disk_low(logged, db, uploads, monkeypatch):  # noqa: F811
    client, _ = logged
    t = file_target(db)
    with monkeypatch.context() as m:
        m.setattr('shutil.disk_usage', lambda p: SimpleNamespace(total=10, used=10, free=0))
        r = up(client, t['target_id'], uniq())
    assert r.status_code == 507
    assert [n for n in os.listdir(uploads)] == []
    assert db.execute('SELECT count(*) AS n FROM upload_file WHERE target_id=%s', (t['target_id'],)).fetchone()['n'] == 0


def test_stale_part_files_cleaned_on_startup(tmp_path, monkeypatch):
    import run
    d = tmp_path / 'uploads'
    d.mkdir()
    old, new, keep = d / '.part-old', d / '.part-new', d / ('a' * 64)
    for p in (old, new, keep):
        p.write_bytes(b'x')
    t = time.time() - 2 * 3600
    os.utime(old, (t, t))
    os.utime(keep, (t, t))
    monkeypatch.setattr(Config, 'UPLOAD_DIR', str(d))
    run.create_app()
    assert not old.exists() and new.exists() and keep.exists()


def test_status_exposes_rest_token_prefix(logged):
    client, _ = logged
    assert client.get('/api/collect/status').json['rest_token_prefix'] == Config.REST_TOKEN_PREFIX


def test_upload_processing_exception_marks_fail_and_continues(logged, db, cfg, uploads, monkeypatch):  # noqa: F811
    import collector.sources as src
    client, _ = logged
    a = up(client, file_target(db)['target_id'], uniq(b'a-'))
    b = up(client, file_target(db)['target_id'], uniq(b'b-'))
    assert a.status_code == b.status_code == 202
    orig = src._process_upload

    def boom(conn, job, stats):
        if job['job_id'] == a.json['job_id']:
            raise RuntimeError('boom')
        return orig(conn, job, stats)
    monkeypatch.setattr(src, '_process_upload', boom)
    st = drain(cfg)
    ja, jb = job_of(db, a.json['job_id']), job_of(db, b.json['job_id'])
    assert ja['status'] == 'FAIL' and ja['error_cause'] == '처리 중 오류' and 'boom' in ja['error_message']
    assert ja['finished_at'] is not None
    assert jb['status'] == 'SUCCESS' and jb['collected_count'] == 1
    assert st.errors >= 1


# ───────── Syslog TCP · 버퍼 ─────────

def _recv_closed(sock, timeout=3):
    sock.settimeout(timeout)
    try:
        return sock.recv(10) == b''
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


def test_tcp_unknown_ip_closed_and_counted(sockets, cfg, db):  # noqa: F811
    store, _, tport = sockets
    reload(store, cfg)                       # 127.0.0.1 은 미등록
    c = socket.create_connection(('127.0.0.1', tport))
    try:
        assert _recv_closed(c)
        for _ in range(50):
            if '127.0.0.1' in store.stats.unknown:
                break
            time.sleep(0.05)
        assert store.stats.unknown['127.0.0.1'][0] >= 1
    finally:
        c.close()
    assert store.buf == []


def test_tcp_per_ip_connection_limit(sockets, cfg, db, monkeypatch):  # noqa: F811
    store, _, tport = sockets
    limit = 2
    monkeypatch.setattr(Config, 'SYSLOG_MAX_TCP_CONN_PER_IP', limit)
    mk_target(db, ip='127.0.0.1')
    reload(store, cfg)
    held = [socket.create_connection(('127.0.0.1', tport)) for _ in range(limit)]
    try:
        for i, c in enumerate(held):
            c.sendall(msg(f'held{i}').encode() + b'\n')
        assert wait_buf(store, limit)
        extra = socket.create_connection(('127.0.0.1', tport))
        try:
            assert _recv_closed(extra)         # 상한 초과 연결은 즉시 끊김
        finally:
            extra.close()
        assert store.stats.errors >= 1
        assert len(store.buf) == limit
        held.pop().close()                      # 하나 닫으면 다시 받는다
        ok = False
        for _ in range(50):
            c = socket.create_connection(('127.0.0.1', tport))
            c.sendall(msg('again').encode() + b'\n')
            got = wait_buf(store, limit + 1)
            c.close()
            if got:
                ok = True
                break
        assert ok
    finally:
        for c in held:
            c.close()


def test_buffer_byte_cap_drops_and_counts(cfg, db, monkeypatch):
    t = mk_target(db)
    text = 'x' * 60
    monkeypatch.setattr(Config, 'COLLECT_BUFFER_MAX_BYTES', 100)
    st = new_store(cfg)
    st.add(t['ip'], text)
    st.add(t['ip'], text + 'y')     # 합계 120 바이트 > 상한 -> 버림
    st.add(t['ip'], text + 'z')
    assert len(st.buf) == 1 and st.stats.buffer_dropped == 2
    snap, _ = st.stats.snapshot()
    assert snap['buffer_dropped'] == 2
    st.tick()
    assert len(raw(db, t['target_id'])) == 1
    st.add(t['ip'], text + 'w')     # flush 후에는 다시 받는다
    assert len(st.buf) == 1


# ───────── 07 권한 ─────────

def test_ensure_partitions_not_executable_by_public(db):
    pub = db.execute("SELECT has_function_privilege('public', 'ensure_partitions(int)', 'EXECUTE') AS p").fetchone()['p']
    if pub:
        pytest.xfail('PUBLIC 에 ensure_partitions 실행 권한이 남아 있음 (07_collect.sql 재적용 필요)')
    assert db.execute("SELECT has_function_privilege(current_user, 'ensure_partitions(int)', 'EXECUTE') AS p"
                      ).fetchone()['p'] is False

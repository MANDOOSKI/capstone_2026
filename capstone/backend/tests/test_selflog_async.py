"""SIEM 자체 기록의 비동기 전송 (큐 + 데몬 스레드). syslog 는 항상 monkeypatch — 실제로 보내지 않는다."""
import queue
import threading
import time
import uuid

import pytest

from config import Config
from conftest import do_login, mk_user  # noqa: F401
from services import selflog


@pytest.fixture
def capture(app, monkeypatch):
    out = []
    monkeypatch.setattr(selflog.syslog, 'syslog', lambda level, msg: out.append((level, msg)))
    monkeypatch.setattr(selflog.syslog, 'openlog', lambda *a, **k: None)
    monkeypatch.setitem(app.config, 'SIREN_SYSLOG_ENABLED', True)
    monkeypatch.setattr(Config, 'SIREN_SYSLOG_ENABLED', True)
    monkeypatch.setattr(selflog, '_queue', None)         # 이 테스트 전용 큐 · 스레드를 새로 만든다
    return out


def wait_for(cond, sec=5):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_worker_delivers_in_order(capture):
    for i in range(5):
        selflog._enqueue(selflog.NOTICE, f'event=t seq={i}')
    assert wait_for(lambda: len(capture) == 5)
    assert [m for _, m in capture] == [f'event=t seq={i}' for i in range(5)]


def test_queue_size_from_config(capture):
    selflog._enqueue(selflog.NOTICE, 'event=t')
    assert selflog._queue.maxsize == Config.SELFLOG_QUEUE_MAX


def test_full_queue_drops_and_counts_without_blocking(monkeypatch):
    q = queue.Queue(maxsize=1)
    q.put((selflog.NOTICE, 'event=old'))
    monkeypatch.setattr(selflog, '_queue', q)           # 소비하는 스레드가 없는 가득 찬 큐
    before = selflog.dropped
    t0 = time.monotonic()
    for _ in range(50):
        selflog._enqueue(selflog.NOTICE, 'event=new')
    assert time.monotonic() - t0 < 0.5
    assert selflog.dropped - before == 50 and q.qsize() == 1


def test_slow_syslog_does_not_block_request(app, mk_user, monkeypatch):
    got = []
    release = threading.Event()

    def slow(level, msg):
        release.wait(5)                                  # syslog 가 막힌 상태
        got.append(msg)
    monkeypatch.setattr(selflog.syslog, 'syslog', slow)
    monkeypatch.setattr(selflog.syslog, 'openlog', lambda *a, **k: None)
    monkeypatch.setitem(app.config, 'SIREN_SYSLOG_ENABLED', True)
    monkeypatch.setattr(Config, 'SIREN_SYSLOG_ENABLED', True)
    monkeypatch.setattr(selflog, '_queue', None)
    u = mk_user()
    c = app.test_client()
    t0 = time.monotonic()
    assert do_login(c, u).status_code == 200
    assert c.post('/api/auth/login', json={'login_id': 'nobody_' + uuid.uuid4().hex[:6], 'password': 'x'}).status_code == 401
    assert time.monotonic() - t0 < 4                      # syslog 대기(최대 5초)에 묶이지 않음
    assert got == []                                       # 아직 전송 전
    release.set()
    assert wait_for(lambda: len(got) >= 2)
    assert any(m.startswith('event=login_success') for m in got)


def test_enqueue_never_raises(monkeypatch):
    class Boom:
        def put_nowait(self, *_):
            raise RuntimeError('boom')
    monkeypatch.setattr(selflog, '_queue', Boom())
    selflog._enqueue(selflog.NOTICE, 'event=x')            # 예외를 밖으로 내보내지 않는다


def test_send_failure_is_swallowed(monkeypatch):
    monkeypatch.setattr(selflog.syslog, 'openlog', lambda *a, **k: None)
    monkeypatch.setattr(selflog.syslog, 'syslog', lambda *a: (_ for _ in ()).throw(OSError('no syslog')))
    selflog._send(selflog.NOTICE, 'event=x')

"""Syslog 수신 -> 저장 · 중복 · 수집 이력 (수집기 내부 객체를 직접 구동, 운영 수집기와 포트 분리)."""
import socket
import threading
import time
import uuid
from datetime import timedelta

import pytest

from collector.sources import TcpServer, bind_sockets, udp_loop
from collector.store import Stats, Store
from config import Config
from conftest import mk_target, setting, uniq_ip
from database.db import connect
from services.common import now_utc


def new_store(cfg):
    s = Store(cfg, Stats(), threading.Event())
    reload(s, cfg)
    return s


def reload(store, cfg):
    c = connect(cfg)
    try:
        c.autocommit = True
        store.refresh_targets(c, force=True)
    finally:
        c.close()


def raw(db, tid):
    return db.execute('SELECT *, host(sender_ip) AS ip FROM raw_log WHERE target_id=%s ORDER BY raw_log_id',
                      (tid,)).fetchall()


def jobs(db, tid):
    return db.execute('SELECT * FROM collect_job WHERE target_id=%s ORDER BY job_id', (tid,)).fetchall()


def msg(tag=''):
    return f'<38>Nov 29 10:00:00 h sshd: {tag} {uuid.uuid4().hex}'


def window_min(db=None):
    return int(setting('collect.syslog_job_window_min'))


# ───────── 저장 · 대상 매칭 ─────────

def test_store_basic_fields(cfg, db):  # No 25-27
    t = mk_target(db)
    st = new_store(cfg)
    texts = [msg(i) for i in range(3)]
    for x in texts:
        st.add(t['ip'], x)
    st.tick()
    rows = raw(db, t['target_id'])
    assert [r['raw_message'] for r in rows] == texts
    j = jobs(db, t['target_id'])
    assert len(j) == 1 and j[0]['status'] == 'RUNNING' and j[0]['trigger_type'] == 'AUTO'
    assert j[0]['collect_method'] == 'SYSLOG' and j[0]['collected_count'] == 3
    for r in rows:
        assert r['target_id'] == t['target_id'] and r['log_type_code'] == t['log_type_code']
        assert r['ip'] == t['ip'] and r['job_id'] == j[0]['job_id'] and r['parse_status'] == 'PENDING'
    last = db.execute('SELECT last_collected_at FROM collect_target WHERE target_id=%s', (t['target_id'],)).fetchone()
    assert last['last_collected_at'] is not None


def test_unknown_inactive_deleted_dropped(cfg, db):  # No 28
    inactive = mk_target(db, active=False)
    deleted = mk_target(db)
    db.execute('UPDATE collect_target SET deleted_at = now(), is_active = false WHERE target_id=%s',
               (deleted['target_id'],))
    unknown = uniq_ip()
    st = new_store(cfg)
    for ip, n in ((inactive['ip'], 2), (deleted['ip'], 3), (unknown, 4)):
        for _ in range(n):
            st.add(ip, msg())
    st.tick()
    for t in (inactive, deleted):
        assert raw(db, t['target_id']) == [] and jobs(db, t['target_id']) == []
    snap, _ = st.stats.snapshot()
    counts = {d['ip']: d['count'] for d in snap['dropped_unknown']}
    assert counts[inactive['ip']] == 2 and counts[deleted['ip']] == 3 and counts[unknown] == 4


def test_unknown_max_entries_bounded(cfg, db, monkeypatch):
    monkeypatch.setattr(Config, 'COLLECT_UNKNOWN_MAX', 5)
    st = new_store(cfg)
    for _ in range(12):
        st.add(uniq_ip(), msg())
    assert len(st.stats.unknown) == 5


def test_tls_target_fail_once_per_window(cfg, db):  # No 29
    t = mk_target(db, protocol='TLS')
    st = new_store(cfg)
    st.add(t['ip'], msg())         # 수신하지 않음
    st.tick()
    st.tick()
    assert raw(db, t['target_id']) == []
    j = jobs(db, t['target_id'])
    assert len(j) == 1 and j[0]['status'] == 'FAIL' and j[0]['error_cause'] == 'TLS 미지원'
    # 재시작(새 Store)해도 같은 구간에는 다시 남기지 않음
    st2 = new_store(cfg)
    st2.tick()
    assert len(jobs(db, t['target_id'])) == 1


# ───────── 중복 (No 43-44) ─────────

def test_duplicate_across_flushes(cfg, db):  # No 43
    t = mk_target(db)
    st = new_store(cfg)
    same = msg('dup')
    st.add(t['ip'], same)
    st.tick()
    st.add(t['ip'], same)
    st.tick()
    assert len(raw(db, t['target_id'])) == 2      # Q14: Syslog 는 중복 제거 없음
    j = jobs(db, t['target_id'])[0]
    assert j['collected_count'] == 2 and j['duplicate_count'] == 0


def test_duplicate_within_same_batch(cfg, db):  # No 43
    t = mk_target(db)
    st = new_store(cfg)
    same = msg('batch')
    for _ in range(3):
        st.add(t['ip'], same)
    st.tick()
    assert len(raw(db, t['target_id'])) == 3      # Q14
    j = jobs(db, t['target_id'])[0]
    assert (j['collected_count'], j['duplicate_count']) == (3, 0)


def test_duplicate_outside_window_is_stored(cfg, db):  # No 44
    t = mk_target(db)
    st = new_store(cfg)
    same = msg('old')
    st.add(t['ip'], same)
    st.tick()
    d = int(setting('collect.dedup_window_min'))
    db.execute('UPDATE raw_log SET received_at = received_at - make_interval(mins => %s) WHERE target_id=%s',
               (d + 1, t['target_id']))
    st.add(t['ip'], same)
    st.tick()
    assert len(raw(db, t['target_id'])) == 2
    assert jobs(db, t['target_id'])[0]['duplicate_count'] == 0


def test_duplicate_is_per_target(cfg, db):  # No 43
    a, b = mk_target(db), mk_target(db)
    st = new_store(cfg)
    same = msg('shared')
    st.add(a['ip'], same)
    st.add(b['ip'], same)
    st.tick()
    assert len(raw(db, a['target_id'])) == len(raw(db, b['target_id'])) == 1


# ───────── 수집 이력 (No 50-54) ─────────

def test_job_accumulates_and_closes_success(cfg, db):  # No 50-52
    t = mk_target(db)
    st = new_store(cfg)
    st.add(t['ip'], msg())
    st.tick()
    st.add(t['ip'], msg())
    st.add(t['ip'], msg())
    st.tick()
    j = jobs(db, t['target_id'])
    assert len(j) == 1 and j[0]['status'] == 'RUNNING' and j[0]['collected_count'] == 3
    assert j[0]['finished_at'] is None
    w = st.windows[t['target_id']]
    c = connect(cfg)
    c.autocommit = True
    st.close_windows(c, w.end + timedelta(seconds=1))
    c.close()
    j = jobs(db, t['target_id'])[0]
    assert j['status'] == 'SUCCESS' and j['finished_at'] == w.end
    assert t['target_id'] not in st.windows


def test_window_rollover_creates_new_job_and_closes_old(cfg, db):  # No 50
    t = mk_target(db)
    st = new_store(cfg)
    st.add(t['ip'], msg())
    st.tick()
    w = st.windows[t['target_id']]
    w.end = now_utc() - timedelta(seconds=1)   # 구간이 방금 끝난 것으로 만든다 (sleep 대신)
    st.add(t['ip'], msg())
    st.tick()
    j = jobs(db, t['target_id'])
    assert len(j) == 2
    assert j[0]['status'] == 'SUCCESS' and j[0]['collected_count'] == 1
    assert j[1]['status'] == 'RUNNING' and j[1]['collected_count'] == 1
    assert j[1]['started_at'] >= j[0]['finished_at']


def test_partial_when_store_error(cfg, db):  # No 51 (white-box: 저장 오류 표시 후 마감)
    t = mk_target(db)
    st = new_store(cfg)
    st.add(t['ip'], msg())
    st.tick()
    w = st.windows[t['target_id']]
    w.error = True
    c = connect(cfg)
    c.autocommit = True
    st.close_windows(c, w.end + timedelta(seconds=1))
    c.close()
    assert jobs(db, t['target_id'])[0]['status'] == 'PARTIAL'


def test_no_logs_no_job(cfg, db):  # No 50
    t = mk_target(db)
    st = new_store(cfg)
    c = connect(cfg)
    c.autocommit = True
    st.tick()
    st.close_windows(c, now_utc() + timedelta(days=2))
    c.close()
    assert jobs(db, t['target_id']) == []


def test_recover_closes_old_running_and_resumes_current(cfg, db):  # 재시작 복구
    old, cur = mk_target(db), mk_target(db)
    wm = window_min()
    old_start = now_utc() - timedelta(minutes=wm * 3)
    cur_start = now_utc()
    jid_old = db.execute("INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, status) "
                         "VALUES (%s,'SYSLOG','AUTO',%s,'RUNNING') RETURNING job_id",
                         (old['target_id'], old_start)).fetchone()['job_id']
    jid_cur = db.execute("INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, status) "
                         "VALUES (%s,'SYSLOG','AUTO',%s,'RUNNING') RETURNING job_id",
                         (cur['target_id'], cur_start)).fetchone()['job_id']
    rest = mk_target(db, method='REST_API', api_url='http://127.0.0.1:9/x', collect_cron='* * * * *')
    jid_rest = db.execute("INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, status) "
                          "VALUES (%s,'REST_API','AUTO',now(),'RUNNING') RETURNING job_id",
                          (rest['target_id'],)).fetchone()['job_id']
    st = Store(cfg, Stats(), threading.Event())
    c = connect(cfg)
    c.autocommit = True
    st.recover(c)
    c.close()
    q = lambda i: db.execute('SELECT * FROM collect_job WHERE job_id=%s', (i,)).fetchone()  # noqa: E731
    assert q(jid_old)['status'] == 'SUCCESS' and q(jid_old)['finished_at'] is not None
    assert q(jid_cur)['status'] == 'RUNNING'
    assert st.windows[cur['target_id']].job_id == jid_cur
    r = q(jid_rest)
    assert r['status'] == 'FAIL' and r['error_cause'] == '수집기 재시작'
    # 이어쓰기: 같은 job 에 누적
    st.add(cur['ip'], msg())
    st.tick()
    assert len(jobs(db, cur['target_id'])) == 1 and q(jid_cur)['collected_count'] == 1


# ───────── 건수 상한 flush ─────────

def test_flush_when_batch_size_reached(cfg, db, monkeypatch):
    monkeypatch.setattr(Config, 'COLLECT_BATCH_SIZE', 3)
    monkeypatch.setattr(Config, 'COLLECT_FLUSH_SEC', 60)     # 시간 조건으로는 저장되지 않게
    t = mk_target(db)
    st = Store(cfg, Stats(), threading.Event())
    th = threading.Thread(target=st.run)
    th.start()
    try:
        assert st.targets_ready.wait(10)
        # 대상은 recover 이후 목록에 있어야 하므로 한 번 더 강제 갱신
        c = connect(cfg)
        c.autocommit = True
        st.refresh_targets(c, force=True)
        c.close()
        for _ in range(3):
            st.add(t['ip'], msg())
        for _ in range(100):
            if len(raw(db, t['target_id'])) == 3:
                break
            time.sleep(0.1)
        assert len(raw(db, t['target_id'])) == 3
    finally:
        st.stop.set()
        with st.cond:
            st.cond.notify_all()
        th.join(10)


# ───────── 실제 소켓 (UDP · TCP) ─────────

@pytest.fixture
def sockets(cfg, db, monkeypatch):
    monkeypatch.setattr(Config, 'SYSLOG_BIND', '127.0.0.1')
    monkeypatch.setattr(Config, 'SYSLOG_PORT', 0)           # 운영 수집기(5514)와 겹치지 않게 임의 포트
    monkeypatch.setattr(Config, 'COLLECT_FLUSH_SEC', 0.2)
    # 127.0.0.1 로 활성 SYSLOG 대상은 하나만 가능 -> 기존 것을 비활성화 (siren_test 전용)
    db.execute("UPDATE collect_target SET is_active = false WHERE collect_method='SYSLOG' "
               "AND ip_address = '127.0.0.1' AND is_active AND deleted_at IS NULL")
    udp, tcp = bind_sockets()
    stats = Stats()
    stop = threading.Event()
    store = Store(cfg, stats, stop)
    ts = TcpServer(tcp, store, stats, stop)
    threads = [threading.Thread(target=udp_loop, args=(udp, store, stats, stop)),
               threading.Thread(target=ts.serve)]
    for th in threads:
        th.start()
    yield store, udp.getsockname()[1], tcp.getsockname()[1]
    stop.set()
    for th in threads:
        th.join(5)
    ts.close_all()
    udp.close()
    tcp.close()
    db.execute("UPDATE collect_target SET is_active = false WHERE ip_address = '127.0.0.1' AND collect_method='SYSLOG'")


def wait_buf(store, n):
    for _ in range(100):
        with store.cond:
            if len(store.buf) >= n:
                return True
        time.sleep(0.05)
    return False


def test_socket_udp_and_tcp_stored(sockets, cfg, db):  # No 25-27
    store, uport, tport = sockets
    t = mk_target(db, ip='127.0.0.1')
    reload(store, cfg)
    u = [msg('udp') for _ in range(2)]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for m in u:
        s.sendto(m.encode(), ('127.0.0.1', uport))
    s.close()
    tl = [msg('tcp-nl') for _ in range(2)]
    to = [msg('tcp-oct') for _ in range(2)]
    with socket.create_connection(('127.0.0.1', tport)) as c:
        c.sendall(b''.join(m.encode() + b'\n' for m in tl))
    with socket.create_connection(('127.0.0.1', tport)) as c:
        c.sendall(b''.join(b'%d %s' % (len(m.encode()), m.encode()) for m in to))
    assert wait_buf(store, 6)
    store.tick()
    rows = raw(db, t['target_id'])
    assert sorted(r['raw_message'] for r in rows) == sorted(u + tl + to)
    jid = jobs(db, t['target_id'])[0]['job_id']
    assert all(r['ip'] == '127.0.0.1' and r['job_id'] == jid and r['log_type_code'] == t['log_type_code']
               for r in rows)


def test_socket_inactive_dropped_and_counted(sockets, cfg, db):  # No 28
    store, uport, tport = sockets
    t = mk_target(db, ip='127.0.0.1', active=False)
    reload(store, cfg)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(3):
        s.sendto(msg().encode(), ('127.0.0.1', uport))
    s.close()
    for _ in range(100):
        snap, _ = store.stats.snapshot()
        if snap['received_total'] >= 3:
            break
        time.sleep(0.05)
    store.tick()
    assert raw(db, t['target_id']) == []
    assert store.stats.unknown['127.0.0.1'][0] == 3

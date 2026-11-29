"""파서 프로세스 신규 동작: 반복 펼치기 · 업로드 시각 신뢰 · 송신지 제한 · 처리 중단 표시와 반복 처리 방지."""
import uuid
from datetime import datetime, timezone

import pytest

import parser.__main__ as pmain
from config import Config
from conftest import mk_target, setting
from logsupport import hdr_now, mk_raw, mk_upload_job
from parser import engine

SSH = 'Failed password for root from 203.0.113.5 port 22 ssh2'


@pytest.fixture(autouse=True)
def _big_batch(monkeypatch):
    monkeypatch.setattr(Config, 'PARSE_BATCH_SIZE', 100000)


@pytest.fixture
def parser(cfg):
    return pmain.Parser(cfg, pmain.Stats())


def drain(p):
    while p.run_batch():
        pass


def res(db, raw_id):
    return db.execute('SELECT * FROM parse_result WHERE raw_log_id=%s ORDER BY attempt_no, parse_result_id',
                      (raw_id,)).fetchall()


def events(db, raw_id):
    return db.execute('SELECT * FROM normalized_event WHERE raw_log_id=%s ORDER BY event_id', (raw_id,)).fetchall()


def status(db, raw):
    return db.execute('SELECT parse_status FROM raw_log WHERE raw_log_id=%s AND received_at=%s', raw).fetchone()['parse_status']


# ───────── 반복 펼치기 (Q14) ─────────

def test_repeat_expanded_into_events(parser, db):
    t = mk_target(db)
    limit = int(setting('parse.repeat_expand_max'))
    n = max(2, min(3, limit))
    raw = mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: message repeated {n} times: [ {SSH}]')
    drain(parser)
    ev = events(db, raw[0])
    assert len(ev) == n and status(db, raw) == 'SUCCESS'
    assert [e['extra']['repeat_index'] for e in ev] == list(range(1, n + 1))
    assert all(e['extra']['repeat'] == n and 'repeat_truncated' not in e['extra'] for e in ev)
    assert all(e['event_type_code'] == 'ssh_auth_failed' and str(e['source_ip']) == '203.0.113.5' for e in ev)
    r = res(db, raw[0])
    assert len(r) == 1 and r[0]['status'] == 'SUCCESS'                       # parse_result 는 1행
    assert ev[0]['normalized_json']['extra']['repeat_index'] == 1


def test_repeat_truncated_at_limit(parser, db):
    t = mk_target(db)
    limit = int(setting('parse.repeat_expand_max'))
    raw = mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: message repeated {limit + 40} times: [ {SSH}]')
    drain(parser)
    ev = events(db, raw[0])
    assert len(ev) == limit and all(e['extra']['repeat_truncated'] is True and e['extra']['repeat'] == limit + 40 for e in ev)
    assert len(res(db, raw[0])) == 1


def test_repeat_in_kv_is_not_expanded(parser, db):
    # key=value 의 repeat= 는 펼치기 대상이 아니다 (규칙의 repeat 그룹만)
    t = mk_target(db)
    raw = mk_raw(db, t, f'<85>{hdr_now()} siem siren[9]: event=admin_action user=admin repeat=500', sender_ip='127.0.0.1')
    drain(parser)
    ev = events(db, raw[0])
    assert len(ev) == 1 and 'repeat_index' not in ev[0]['extra']


# ───────── siren syslog 줄 (N1) ─────────

def test_siren_syslog_lines_generic_for_any_sender(parser, db):
    t = mk_target(db)
    line = f'<85>{hdr_now()} siem siren[9]: event=login_failed user=admin src_ip=192.0.2.9'
    raws = [mk_raw(db, t, line, sender_ip=ip) for ip in ('127.0.0.1', '::1', None, t['ip'])]
    drain(parser)
    for r in raws:
        e = events(db, r[0])[0]
        assert e['event_type_code'] == 'syslog_generic' and e['user_account'] is None and e['source_ip'] is None


# ───────── 시각 (H2) · 업로드 ─────────

def test_forged_time_replaced_but_upload_keeps_original(parser, db):
    t = mk_target(db)
    msg = '<38>2020-01-02T03:04:05Z h sshd[1]: ' + SSH
    live = mk_raw(db, t, msg)
    up = mk_raw(db, t, msg, job_id=mk_upload_job(db, t))
    drain(parser)
    e = events(db, live[0])[0]
    assert abs((e['event_time'] - live[1]).total_seconds()) < 1 and e['extra']['claimed_time'] == '2020-01-02T03:04:05Z'
    assert e['extra']['time_skew_sec'] < 0
    e = events(db, up[0])[0]
    assert e['event_time'] == datetime(2020, 1, 2, 3, 4, 5, tzinfo=timezone.utc) and 'claimed_time' not in e['extra']
    assert e['extra']['time_skew_sec'] < 0


def test_headerless_upload_line_classified(parser, db):
    t = mk_target(db, method='FILE_UPLOAD')
    raw = mk_raw(db, t, '203.0.113.7 - bob [02/Jan/2020:12:04:05 +0900] "GET /admin HTTP/1.1" 403 153',
                 job_id=mk_upload_job(db, t), sender_ip=None)
    live = mk_raw(db, t, '203.0.113.7 - bob [02/Jan/2020:12:04:05 +0900] "GET /admin HTTP/1.1" 403 153', sender_ip=None)
    drain(parser)
    e = events(db, raw[0])[0]
    assert e['event_type_code'] == 'http_403' and e['event_time'] == datetime(2020, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert events(db, live[0])[0]['event_time'] == live[1]


# ───────── 처리 중단 표시 · 반복 처리 방지 (L1 · N3) ─────────

INFLIGHT = pmain.INFLIGHT
KILL = 'KILL-'


def _restart(cfg):
    """프로세스 재시작을 흉내: 새 Parser (기동 직후 첫 배치는 의심 처리)"""
    return pmain.Parser(cfg, pmain.Stats())


def _crash_all(cfg, monkeypatch, times):
    """파싱 중 프로세스가 죽는 일(전부 KeyboardInterrupt)이 times 번 — 일시 장애"""
    real = engine.parse
    for _ in range(times):
        monkeypatch.setattr(engine, 'parse', lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
        with pytest.raises(KeyboardInterrupt):
            _restart(cfg).run_batch()
    monkeypatch.setattr(engine, 'parse', real)


def _restart_until_stable(cfg, rounds=25):
    """죽으면 다시 시작. 안정되면(처리할 행이 없음) 몇 번 죽었는지 돌려준다."""
    deaths = 0
    for _ in range(rounds):
        p = _restart(cfg)
        try:
            while p.run_batch():
                pass
            return deaths
        except KeyboardInterrupt:
            deaths += 1
    raise AssertionError('안정되지 않음 (무한 재처리)')


def test_crash_leaves_marker_then_retry_succeeds(cfg, db, monkeypatch):
    t = mk_target(db)
    raw = mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: {SSH}')
    _crash_all(cfg, monkeypatch, 1)
    r = res(db, raw[0])
    assert [(x['attempt_no'], x['status'], x['fail_reason']) for x in r] == [(1, 'FAIL', INFLIGHT)]
    assert status(db, raw) == 'PENDING' and events(db, raw[0]) == []
    drain(_restart(cfg))
    r = res(db, raw[0])
    assert status(db, raw) == 'SUCCESS' and r[-1]['status'] == 'SUCCESS' and len(events(db, raw[0])) == 1
    assert r[-1]['fail_reason'] is None


@pytest.mark.parametrize('extra', [0, 1, 2])
def test_transient_failures_never_give_up(cfg, db, monkeypatch, extra):
    # 일시 장애가 제한 횟수(+extra) 만큼 반복돼도 정상 행은 모두 처리된다
    t = mk_target(db)
    limit = int(Config.PARSE_MAX_INFLIGHT_RETRY)
    rows = [mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: {SSH}') for _ in range(3)]
    _crash_all(cfg, monkeypatch, limit + 1 + extra)
    drain(_restart(cfg))
    assert [status(db, r) for r in rows] == ['SUCCESS'] * 3
    assert all(len(events(db, r[0])) == 1 for r in rows)
    assert all(res(db, r[0])[-1]['fail_reason'] != pmain.REPEATED for r in rows)


def test_poison_row_gives_up_alone(cfg, db, monkeypatch):
    t = mk_target(db)
    tag = uuid.uuid4().hex
    good = [mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: {SSH}') for _ in range(3)]
    poison = mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: {SSH} {KILL}{tag}')
    real = engine.parse

    def parse(raw, *a, **k):
        if KILL + tag in raw:
            raise KeyboardInterrupt()                       # 이 행을 처리하면 프로세스가 죽는다
        return real(raw, *a, **k)
    monkeypatch.setattr(engine, 'parse', parse)
    deaths = _restart_until_stable(cfg)
    assert deaths >= int(Config.PARSE_MAX_INFLIGHT_RETRY)
    assert [status(db, r) for r in good] == ['SUCCESS'] * 3                       # 다른 행은 영향 없음
    assert status(db, poison) == 'FAIL' and events(db, poison[0]) == []
    last = res(db, poison[0])[-1]
    assert last['status'] == 'FAIL' and last['fail_reason'] == pmain.REPEATED and last['parse_rule_id'] is None
    n = len(res(db, poison[0]))
    _restart_until_stable(cfg)                                                      # 더는 처리하지 않는다
    assert len(res(db, poison[0])) == n
    # 재파싱(웹이 FAIL -> PENDING) 하면 카운트가 초기화돼 고쳐진 뒤에는 정상 처리
    monkeypatch.setattr(engine, 'parse', real)
    db.execute("UPDATE raw_log SET parse_status='PENDING' WHERE raw_log_id=%s AND received_at=%s", poison)
    _restart_until_stable(cfg)
    assert status(db, poison) == 'SUCCESS' and len(events(db, poison[0])) == 1
    assert res(db, poison[0])[-1]['status'] == 'SUCCESS'


def test_new_rows_are_processed_in_batch_without_markers(cfg, db):
    t = mk_target(db)
    rows = [mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: {SSH}') for _ in range(4)]
    drain(_restart(cfg))
    for r in rows:
        x = res(db, r[0])
        assert [(a['attempt_no'], a['status'], a['fail_reason']) for a in x] == [(1, 'SUCCESS', None)]


def test_marker_row_becomes_result_no_extra_rows(parser, db):
    t = mk_target(db)
    raw = mk_raw(db, t, f'<38>{hdr_now()} h sshd[1]: {SSH}')
    bad = mk_raw(db, t, 'garbage line')
    drain(parser)
    assert [(x['attempt_no'], x['status']) for x in res(db, raw[0])] == [(1, 'SUCCESS')]
    r = res(db, bad[0])
    assert len(r) == 1 and r[0]['status'] == 'FAIL' and r[0]['fail_reason'] != INFLIGHT

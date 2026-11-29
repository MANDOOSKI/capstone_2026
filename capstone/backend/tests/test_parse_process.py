"""파서 프로세스 (parser.__main__ 의 Parser 를 siren_test 에서 직접 구동). 운영 파서와 무관."""
import json
import re
import threading
import time
import uuid

import pytest

import parser.__main__ as pmain
from config import Config
from conftest import mk_target, setting
from database.db import connect
from logsupport import mk_raw, window
from parser import engine

OK_MSG = '<38>Nov 29 22:00:05 web-01 sshd[2211]: Failed password for invalid user {u} from 203.0.113.47 port 52331 ssh2'
GENERIC_MSG = '<13>Nov 29 22:00:05 h cron[1]: ({u}) CMD (run-parts)'


@pytest.fixture(autouse=True)
def _big_batch(monkeypatch):
    # 다른 테스트가 남긴 PENDING 행이 있어도 한 번에 모두 처리되도록 배치를 크게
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


def status(db, raw_id):
    return db.execute('SELECT parse_status FROM raw_log WHERE raw_log_id=%s', (raw_id,)).fetchone()['parse_status']


def events(db, raw_id):
    return db.execute('SELECT * FROM normalized_event WHERE raw_log_id=%s', (raw_id,)).fetchall()


# ───────── PENDING -> SUCCESS / FAIL ─────────

def test_pending_to_success_fail_generic(parser, db):  # No 56-63
    t = mk_target(db)
    u = uuid.uuid4().hex[:6]
    ok = mk_raw(db, t, OK_MSG.format(u=u))
    gen = mk_raw(db, t, GENERIC_MSG.format(u=u))
    bad = mk_raw(db, t, 'not a syslog line ' + u)
    drain(parser)
    assert [status(db, x[0]) for x in (ok, gen, bad)] == ['SUCCESS', 'SUCCESS', 'FAIL']
    ev = events(db, ok[0])
    assert len(ev) == 1
    e = ev[0]
    assert e['event_type_code'] == 'ssh_auth_failed' and e['log_type_code'] == 'AUTH' and e['severity'] is None
    assert e['target_id'] == t['target_id'] and e['raw_received_at'] == ok[1] and e['raw_log_id'] == ok[0]
    assert e['user_account'] == u and str(e['source_ip']) == '203.0.113.47' and e['host_name'] == 'web-01'
    nj = e['normalized_json']
    assert nj['event_type'] == 'ssh_auth_failed' and nj['raw']['raw_log_id'] == ok[0]
    assert nj['raw']['target_id'] == t['target_id'] and nj['rule']['id'] and nj['syslog']['program'] == 'sshd'
    r = res(db, ok[0])
    assert len(r) == 1 and (r[0]['status'], r[0]['attempt_no'], r[0]['fail_reason']) == ('SUCCESS', 1, None)
    assert r[0]['parse_rule_id'] is not None and r[0]['raw_received_at'] == ok[1]
    assert events(db, gen[0])[0]['event_type_code'] == 'syslog_generic'
    assert events(db, bad[0]) == []
    r = res(db, bad[0])
    assert len(r) == 1 and r[0]['status'] == 'FAIL' and r[0]['parse_rule_id'] is None
    assert re.fullmatch(r'[A-Z_]+: .+', r[0]['fail_reason']) and r[0]['fail_reason'].startswith('NO_MATCHING_RULE: ')


def test_fail_with_rule_records_rule_id(parser, db):
    t = mk_target(db)
    raw = mk_raw(db, t, '<38>Nov 29 22:00:05 h sshd[1]: Failed password for root from 1.2.3.4 via x')
    drain(parser)
    r = res(db, raw[0])[0]
    assert status(db, raw[0]) == 'FAIL' and r['fail_reason'].startswith('MISSING_FIELD: ') and r['parse_rule_id']


def test_time_format_failure(parser, db):
    t = mk_target(db)
    raw = mk_raw(db, t, '<38>Feb 30 22:00:05 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2')
    drain(parser)
    assert res(db, raw[0])[0]['fail_reason'].startswith('TIME_FORMAT: ')


def test_stats_counts(parser, db):
    t = mk_target(db)
    mk_raw(db, t, OK_MSG.format(u='a1'))
    mk_raw(db, t, GENERIC_MSG.format(u='a2'))
    mk_raw(db, t, 'junk')
    n = parser.run_batch()
    s = parser.stats
    assert n >= 3 and s.processed == n and s.success + s.fail == n and s.generic >= 1 and s.fail >= 1
    snap, errors = s.snapshot()
    assert snap['processed_total'] == n and snap['errors_recent'] == errors == 0
    assert set(snap) == {'processed_total', 'success_total', 'fail_total', 'generic_total', 'errors_recent'}


# ───────── 행 단위 격리 ─────────

def test_one_row_exception_is_parser_error_others_succeed(parser, db, monkeypatch):
    t = mk_target(db)
    tag = uuid.uuid4().hex
    rows = [mk_raw(db, t, OK_MSG.format(u=f'x{i}') + (f' BOOM-{tag}' if i == 1 else '')) for i in range(4)]
    real = engine.parse

    def flaky(raw, *a, **kw):
        if f'BOOM-{tag}' in raw:
            raise RuntimeError('kaboom')
        return real(raw, *a, **kw)
    monkeypatch.setattr(engine, 'parse', flaky)
    drain(parser)
    st = [status(db, r[0]) for r in rows]
    assert st == ['SUCCESS', 'FAIL', 'SUCCESS', 'SUCCESS']
    r = res(db, rows[1][0])
    assert len(r) == 1 and r[0]['status'] == 'FAIL' and r[0]['parse_rule_id'] is None
    assert r[0]['fail_reason'].startswith('PARSER_ERROR: RuntimeError: kaboom')
    assert events(db, rows[1][0]) == []
    assert all(len(events(db, rows[i][0])) == 1 for i in (0, 2, 3))
    assert parser.stats.errors >= 1


def test_db_error_in_one_row_does_not_break_batch(parser, db, monkeypatch):
    # 이벤트 INSERT 자체가 실패(예: 허용 안 되는 값)해도 그 행만 PARSER_ERROR
    t = mk_target(db)
    good1, bad, good2 = (mk_raw(db, t, OK_MSG.format(u=u)) for u in ('g1', 'bad', 'g2'))
    real = engine.parse

    def poison(raw, *a, **kw):
        ev = real(raw, *a, **kw)
        if 'invalid user bad ' in raw:
            ev['dest_port'] = 10 ** 12           # INTEGER 범위 밖 -> DB 오류
        return ev
    monkeypatch.setattr(engine, 'parse', poison)
    drain(parser)
    assert [status(db, r[0]) for r in (good1, bad, good2)] == ['SUCCESS', 'FAIL', 'SUCCESS']
    assert res(db, bad[0])[0]['fail_reason'].startswith('PARSER_ERROR: ')
    assert events(db, bad[0]) == []


# ───────── 재파싱 ─────────

def test_reparse_increments_attempt_and_keeps_history(parser, db, monkeypatch):  # Q5
    t = mk_target(db)
    raw = mk_raw(db, t, OK_MSG.format(u='re1'))
    real = engine.parse
    monkeypatch.setattr(engine, 'parse', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('first')))
    drain(parser)
    assert status(db, raw[0]) == 'FAIL' and len(res(db, raw[0])) == 1
    monkeypatch.setattr(engine, 'parse', real)
    db.execute("UPDATE raw_log SET parse_status='PENDING' WHERE raw_log_id=%s AND received_at=%s", raw)
    drain(parser)
    r = res(db, raw[0])
    assert [(x['attempt_no'], x['status']) for x in r] == [(1, 'FAIL'), (2, 'SUCCESS')]     # 이전 행 유지
    assert status(db, raw[0]) == 'SUCCESS' and len(events(db, raw[0])) == 1


def test_success_rows_not_reprocessed(parser, db):
    t = mk_target(db)
    raw = mk_raw(db, t, OK_MSG.format(u='once'))
    drain(parser)
    drain(parser)
    assert len(res(db, raw[0])) == 1 and len(events(db, raw[0])) == 1


# ───────── 규칙 재로딩 ─────────

@pytest.fixture
def temp_rule(db):
    made = []

    def _mk(match, extract, mapping='{}', event_type='http_access', priority=1, active=True, program='app'):
        name = 'T-' + uuid.uuid4().hex[:10]
        rid = db.execute(
            """
            INSERT INTO parse_rule (name, category, log_type_code, priority, event_type_code, match_pattern,
                                    extract_pattern, field_mapping, is_active, program_pattern)
            VALUES (%s, 'SYSTEM_EVENT', 'WEB', %s, %s, %s, %s, %s::jsonb, %s, %s) RETURNING parse_rule_id
            """, (name, priority, event_type, match, extract, mapping, active, program)).fetchone()['parse_rule_id']
        made.append(rid)
        return rid
    yield _mk
    for rid in made:
        db.execute('UPDATE parse_rule SET is_active=false WHERE parse_rule_id=%s', (rid,))


def test_rules_reload_on_refresh(parser, db, temp_rule):
    t = mk_target(db)
    tag = 'ZZ' + uuid.uuid4().hex[:8]
    msg = f'<13>Nov 29 22:00:05 h app[1]: {tag} payload'
    first = mk_raw(db, t, msg)
    drain(parser)
    assert events(db, first[0])[0]['event_type_code'] == 'syslog_generic'
    rid = temp_rule(tag, r'(?P<u>' + tag + ')')
    second = mk_raw(db, t, msg)
    drain(parser)                                          # 주기가 지나지 않아 아직 이전 규칙
    assert events(db, second[0])[0]['event_type_code'] == 'syslog_generic'
    parser.loaded_at = None                                # 새로 읽기
    third = mk_raw(db, t, msg)
    drain(parser)
    assert events(db, third[0])[0]['event_type_code'] == 'http_access'
    assert res(db, third[0])[0]['parse_rule_id'] == rid
    db.execute('UPDATE parse_rule SET is_active=false WHERE parse_rule_id=%s', (rid,))   # 비활성 -> 다시 generic
    parser.loaded_at = None
    fourth = mk_raw(db, t, msg)
    drain(parser)
    assert events(db, fourth[0])[0]['event_type_code'] == 'syslog_generic'


def test_bad_rule_skipped_others_work(parser, db, temp_rule):
    t = mk_target(db)
    temp_rule('(unclosed', 'x')
    raw = mk_raw(db, t, OK_MSG.format(u='okk'))
    parser.loaded_at = None
    drain(parser)
    assert status(db, raw[0]) == 'SUCCESS'
    assert parser.rule_errors and any('T-' in n for n, _ in parser.rule_errors)


# ───────── 동시 처리 (SKIP LOCKED) ─────────

def test_two_workers_never_process_same_row(cfg, db, monkeypatch):
    monkeypatch.setattr(Config, 'PARSE_BATCH_SIZE', 7)
    t = mk_target(db)
    rows = [mk_raw(db, t, OK_MSG.format(u=f'c{i}')) for i in range(40)]
    ps = [pmain.Parser(cfg, pmain.Stats()) for _ in range(2)]
    barrier = threading.Barrier(2)

    def work(p):
        barrier.wait()
        for _ in range(200):
            if p.run_batch() == 0:
                break
    th = [threading.Thread(target=work, args=(p,)) for p in ps]
    for x in th:
        x.start()
    for x in th:
        x.join(120)
    ids = [r[0] for r in rows]
    n = db.execute('SELECT count(*) AS n FROM parse_result WHERE raw_log_id = ANY(%s)', (ids,)).fetchone()['n']
    e = db.execute('SELECT count(*) AS n FROM normalized_event WHERE raw_log_id = ANY(%s)', (ids,)).fetchone()['n']
    dup = db.execute('SELECT count(*) AS n FROM (SELECT raw_log_id FROM parse_result WHERE raw_log_id = ANY(%s) '
                     'GROUP BY raw_log_id HAVING count(*) > 1) s', (ids,)).fetchone()['n']
    assert (n, e, dup) == (40, 40, 0)
    assert all(status(db, i) == 'SUCCESS' for i in ids)


# ───────── heartbeat ─────────

def test_heartbeat_row_and_json(cfg, db):
    snap = {'processed_total': 3, 'success_total': 2, 'fail_total': 1, 'generic_total': 0, 'errors_recent': 0}
    pmain.heartbeat(cfg, 'UP', json.dumps(snap))
    row = db.execute("SELECT * FROM service_status WHERE service_code='PARSER'").fetchone()
    assert row['status'] == 'UP' and json.loads(row['message']) == snap
    assert row['name'] == pmain.SERVICE_NAME and row['version'] == pmain.VERSION
    pmain.heartbeat(cfg, 'DEGRADED', '{}')
    assert db.execute("SELECT status FROM service_status WHERE service_code='PARSER'").fetchone()['status'] == 'DEGRADED'


def test_heartbeat_loop_writes_and_stops(cfg, db):
    db.execute("DELETE FROM service_status WHERE service_code='PARSER'")
    stats, stop = pmain.Stats(), threading.Event()
    stats.add(processed=5, success=4, fail=1)
    th = threading.Thread(target=pmain.heartbeat_loop, args=(cfg, stats, stop))
    th.start()
    row = None
    for _ in range(100):
        row = db.execute("SELECT * FROM service_status WHERE service_code='PARSER'").fetchone()
        if row:
            break
        time.sleep(0.05)
    stop.set()
    th.join(10)
    assert not th.is_alive() and row['status'] == 'UP'
    assert json.loads(row['message'])['processed_total'] == 5
    assert float(setting('parse.heartbeat_sec')) > 0


def test_heartbeat_degraded_when_errors(cfg, db):
    db.execute("DELETE FROM service_status WHERE service_code='PARSER'")
    stats, stop = pmain.Stats(), threading.Event()
    stats.add(errors=2)
    th = threading.Thread(target=pmain.heartbeat_loop, args=(cfg, stats, stop))
    th.start()
    row = None
    for _ in range(100):
        row = db.execute("SELECT * FROM service_status WHERE service_code='PARSER'").fetchone()
        if row:
            break
        time.sleep(0.05)
    stop.set()
    th.join(10)
    assert row['status'] == 'DEGRADED' and json.loads(row['message'])['errors_recent'] == 2

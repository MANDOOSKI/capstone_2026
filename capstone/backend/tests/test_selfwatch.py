"""SIEM 자체 이벤트 DB 감시 (parser.selfwatch, N1). siren_test 에서만: 커서 · 대상은 테스트가 직접 만들고 정리한다."""
import io
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

import parser.__main__ as pmain
from conftest import do_login, lock_n, mk_target, setting
from parser.selfwatch import SelfWatch
from services import settings

IP = '203.0.113.9'


@pytest.fixture
def watch(cfg, db):
    """두 커서를 현재 최대 ID 로 맞춘다 (소급 없음). 이후 테스트가 만든 행만 처리된다."""
    for name, table, col in (('login_history', 'login_history', 'history_id'), ('admin_audit_log', 'admin_audit_log', 'audit_id')):
        db.execute(f"INSERT INTO parse_cursor (name, last_id) SELECT %s, COALESCE(max({col}), 0) FROM {table} "
                   f"ON CONFLICT (name) DO UPDATE SET last_id = EXCLUDED.last_id", (name,))
    return SelfWatch(cfg, pmain.setting)


def lh(db, login_id, result, reason=None, user_id=None, age=60):
    return db.execute(
        "INSERT INTO login_history (user_id, input_login_id, client_ip, result, fail_reason, created_at) "
        "VALUES (%s, %s, %s::inet, %s, %s, now() - make_interval(secs => %s)) RETURNING history_id, created_at",
        (user_id, login_id, IP, result, reason, age)).fetchone()


def aud(db, user_id, action, menu='수집 대상 관리', table='collect_target', target_id=None, summary='요약', age=60):
    return db.execute(
        "INSERT INTO admin_audit_log (user_id, menu, action, target_table, target_id, summary, client_ip, created_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s::inet, now() - make_interval(secs => %s)) RETURNING audit_id, created_at",
        (user_id, menu, action, table, target_id, summary, IP, age)).fetchone()


def evs(db, source, ids):
    return db.execute(
        "SELECT *, host(source_ip) AS ip FROM normalized_event WHERE extra->>'source' = %s "
        "AND (extra->>'source_id')::bigint = ANY(%s) ORDER BY event_id", (source, list(ids))).fetchall()


def by_id(db, source, rows):
    out = {}
    for e in evs(db, source, [r['history_id' if source == 'login_history' else 'audit_id'] for r in rows]):
        out.setdefault(int(e['extra']['source_id']), []).append(e)
    return out


def cursor(db, name):
    return db.execute('SELECT last_id FROM parse_cursor WHERE name=%s', (name,)).fetchone()['last_id']


# ───────── 매핑 ─────────

def test_login_history_mapping(watch, db, mk_user):
    u = mk_user('ANALYST')
    lid = u['login_id']
    rows = {
        'ok': lh(db, lid, 'SUCCESS', user_id=u['user_id']),
        'bad': lh(db, lid, 'FAIL', 'BAD_PASSWORD', u['user_id']),
        'lock1': lh(db, lid, 'LOCKED', 'LOCKED', u['user_id']),
        'lock2': lh(db, lid, 'LOCKED', 'LOCKED', u['user_id']),
        'out': lh(db, lid, 'LOGOUT', None, u['user_id']),
        'exp': lh(db, lid, 'EXPIRED', None, u['user_id']),
        'ghost': lh(db, 'nouser_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER'),
    }
    assert watch.run() >= 7
    e = by_id(db, 'login_history', rows.values())
    k = lambda n: e.get(rows[n]['history_id'], [])  # noqa: E731
    assert [x['event_type_code'] for x in k('ok')] == ['siren_login_success'] and k('ok')[0]['extra']['role'] == 'ANALYST'
    assert [x['event_type_code'] for x in k('bad')] == ['siren_login_failed'] and k('bad')[0]['extra']['reason'] == 'BAD_PASSWORD'
    assert [x['event_type_code'] for x in k('lock1')] == ['siren_login_failed', 'siren_account_locked']      # 잠금 후 첫 시도
    assert k('lock1')[0]['extra']['reason'] == 'LOCKED'
    assert [x['event_type_code'] for x in k('lock2')] == ['siren_login_failed']                              # 직전도 LOCKED
    assert [x['event_type_code'] for x in k('out')] == ['siren_logout']
    assert k('exp') == []                                                                                      # EXPIRED 는 없음
    assert [x['event_type_code'] for x in k('ghost')] == ['siren_login_failed'] and k('ghost')[0]['extra']['reason'] == 'NO_USER'
    for name in ('ok', 'bad', 'lock1', 'lock2', 'out'):
        for x in k(name):
            assert x['user_account'] == lid and x['ip'] == IP and x['log_type_code'] == 'AUTH'
            assert x['event_time'] == rows[name]['created_at'] and x['extra']['source'] == 'login_history'
            assert x['extra']['event'] == x['event_type_code'][len('siren_'):]
    assert 'role' not in k('bad')[0]['extra']


def test_real_and_ghost_lock_same_shape(watch, db, mk_user):
    u = mk_user()
    ghost = 'ghost_' + uuid.uuid4().hex[:8]
    n = max(2, lock_n())

    def seq(login_id, uid, fail_reason):
        rows = [lh(db, login_id, 'FAIL', fail_reason, uid) for _ in range(n)]
        rows += [lh(db, login_id, 'LOCKED', 'LOCKED', uid) for _ in range(2)]
        return rows
    real, fake = seq(u['login_id'], u['user_id'], 'BAD_PASSWORD'), seq(ghost, None, 'NO_USER')
    watch.run()
    e = by_id(db, 'login_history', real + fake)

    def shape(rows):
        out = []
        for r in rows:
            for x in e.get(r['history_id'], []):
                reason = x['extra'].get('reason')
                out.append((x['event_type_code'], 'FAIL' if reason in ('BAD_PASSWORD', 'NO_USER') else reason,
                            tuple(sorted(set(x['extra']) - {'source_id', 'reason'}))))
        return out
    assert shape(real) == shape(fake) and any(t == 'siren_account_locked' for t, _, _ in shape(real))


def test_admin_audit_mapping(watch, db, mk_user):
    u = mk_user('ADMIN')
    rows = {
        'create': aud(db, u['user_id'], 'CREATE', target_id='77', summary="수집 대상 'x' 등록"),
        'update': aud(db, u['user_id'], 'UPDATE', menu='위협 탐지 규칙', table='detection_rule', target_id=None),
        'lock': aud(db, None, 'LOCK', menu='인증 관리', table='admin_user', target_id='5'),
        'pw': aud(db, u['user_id'], 'PASSWORD_CHANGE', menu='인증 관리', table='admin_user', target_id='5'),
        'system': aud(db, None, 'DELETE', target_id='9'),
    }
    watch.run()
    e = by_id(db, 'admin_audit_log', rows.values())
    k = lambda n: e.get(rows[n]['audit_id'], [])  # noqa: E731
    assert k('lock') == []                                                  # LOCK 은 가짜 잠금과 구분되므로 제외
    c = k('create')[0]
    assert c['event_type_code'] == 'siren_admin_action' and c['user_account'] == u['login_id'] and c['ip'] == IP
    assert c['extra']['action'] == 'CREATE' and c['extra']['menu'] == '수집 대상 관리' and c['extra']['target'] == 'collect_target:77'
    assert c['extra']['role'] == 'ADMIN' and c['extra']['summary'] == "수집 대상 'x' 등록"
    assert k('update')[0]['extra']['target'] == 'detection_rule'            # target_id 없으면 테이블만
    assert k('pw')[0]['extra']['action'] == 'PASSWORD_CHANGE'
    s = k('system')[0]
    assert s['user_account'] is None and s['extra']['action'] == 'DELETE'


def test_raw_and_parse_result_surrogates(watch, db, mk_user):
    u = mk_user()
    r = lh(db, u['login_id'], 'FAIL', 'BAD_PASSWORD', u['user_id'])
    watch.run()
    e = evs(db, 'login_history', [r['history_id']])[0]
    raw = db.execute('SELECT * FROM raw_log WHERE raw_log_id=%s AND received_at=%s', (e['raw_log_id'], e['raw_received_at'])).fetchone()
    assert raw['raw_message'].startswith(f"[login_history#{r['history_id']}] event=login_failed ")
    assert f"user={u['login_id']}" in raw['raw_message'] and 'reason=BAD_PASSWORD' in raw['raw_message']
    assert raw['parse_status'] == 'SUCCESS' and raw['received_at'] == r['created_at'] and raw['target_id'] == e['target_id']
    pr = db.execute('SELECT * FROM parse_result WHERE raw_log_id=%s', (e['raw_log_id'],)).fetchall()
    assert len(pr) == 1 and (pr[0]['status'], pr[0]['attempt_no'], pr[0]['parse_rule_id']) == ('SUCCESS', 1, None)
    assert e['normalized_json']['event_type'] == 'siren_login_failed' and e['normalized_json']['raw']['raw_log_id'] == e['raw_log_id']
    t = db.execute('SELECT * FROM collect_target WHERE target_id=%s', (e['target_id'],)).fetchone()
    assert t['name'] == setting('parse.self_target_name') and t['collect_method'] == 'FILE_UPLOAD'
    assert str(t['ip_address']) == '127.0.0.1' and t['is_active'] and t['deleted_at'] is None


# ───────── 커서 · 중복 없음 · 원자성 ─────────

def test_cursor_advances_and_no_duplicates(watch, db):
    a = lh(db, 'cur_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
    watch.run()
    watch.run()
    SelfWatch(watch.config, watch.setting).run()                        # 재시작해도 중복 없음
    assert len(evs(db, 'login_history', [a['history_id']])) == 1
    assert cursor(db, 'login_history') >= a['history_id']
    b = lh(db, 'cur_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
    watch.run()
    assert len(evs(db, 'login_history', [a['history_id'], b['history_id']])) == 2


def test_first_start_is_not_retroactive(cfg, db):
    old = lh(db, 'old_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
    db.execute("DELETE FROM parse_cursor WHERE name IN ('login_history', 'admin_audit_log')")
    w = SelfWatch(cfg, pmain.setting)
    assert w.run() == 0
    assert evs(db, 'login_history', [old['history_id']]) == []
    assert cursor(db, 'login_history') >= old['history_id']
    new = lh(db, 'new_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
    w.run()
    assert len(evs(db, 'login_history', [new['history_id']])) == 1 and evs(db, 'login_history', [old['history_id']]) == []


def test_cursor_event_write_is_one_transaction(watch, db, monkeypatch):
    rows = [lh(db, 'tx_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER') for _ in range(3)]
    before = cursor(db, 'login_history')
    real = SelfWatch._insert
    calls = []

    def flaky(conn, *a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError('boom')
        return real(conn, *a, **k)
    monkeypatch.setattr(SelfWatch, '_insert', staticmethod(flaky))
    with pytest.raises(RuntimeError):
        watch.run()
    assert cursor(db, 'login_history') == before and evs(db, 'login_history', [r['history_id'] for r in rows]) == []
    monkeypatch.setattr(SelfWatch, '_insert', staticmethod(real))
    watch.run()
    assert len(evs(db, 'login_history', [r['history_id'] for r in rows])) == 3                 # 정확히 한 번씩


def test_lag_rows_not_read_until_old_enough(watch, db):
    r = lh(db, 'lag_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER', age=0)
    raw_lag = setting('parse.self_watch_lag_sec')   # 되돌릴 때 원래 JSON 값 그대로 (5 → 5.0 이 되지 않게)
    lag = float(raw_lag)
    assert lag > 0
    watch.run()
    assert evs(db, 'login_history', [r['history_id']]) == []                                   # 아직 너무 최근
    db.execute("UPDATE system_setting SET setting_value='0'::jsonb WHERE setting_key='parse.self_watch_lag_sec'")
    settings.clear_cache()
    try:
        watch.run()
        assert len(evs(db, 'login_history', [r['history_id']])) == 1
    finally:
        db.execute("UPDATE system_setting SET setting_value=%s::jsonb WHERE setting_key='parse.self_watch_lag_sec'", (json.dumps(raw_lag),))
        settings.clear_cache()


def test_creates_internal_target_when_missing(watch, db):
    old = db.execute("SELECT setting_value FROM system_setting WHERE setting_key='parse.self_target_name'").fetchone()['setting_value']
    name = 'selfwatch-test-' + uuid.uuid4().hex[:8]
    db.execute("UPDATE system_setting SET setting_value=to_jsonb(%s::text) WHERE setting_key='parse.self_target_name'", (name,))
    settings.clear_cache()
    try:
        r = lh(db, 'mk_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
        watch.run()
        t = db.execute('SELECT * FROM collect_target WHERE name=%s AND deleted_at IS NULL', (name,)).fetchone()
        assert t and t['collect_method'] == 'FILE_UPLOAD' and str(t['ip_address']) == '127.0.0.1' and t['log_type_code'] == 'AUTH'
        assert evs(db, 'login_history', [r['history_id']])[0]['target_id'] == t['target_id']
        r2 = lh(db, 'mk_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
        watch.run()
        assert evs(db, 'login_history', [r2['history_id']])[0]['target_id'] == t['target_id']          # 같은 대상 재사용
        assert db.execute('SELECT count(*) AS n FROM collect_target WHERE name=%s AND deleted_at IS NULL', (name,)).fetchone()['n'] == 1
    finally:
        db.execute("UPDATE system_setting SET setting_value=%s::jsonb WHERE setting_key='parse.self_target_name'",
                   ('"' + old + '"',))
        db.execute("UPDATE collect_target SET deleted_at=now(), is_active=false WHERE name=%s", (name,))
        settings.clear_cache()


def test_web_login_rows_become_events(watch, db, app, mk_user):
    """실제 웹 로그인이 남긴 login_history 가 감시를 거쳐 siren_* 가 된다 (lag 를 0 으로)."""
    u = mk_user()
    c = app.test_client()
    do_login(c, u, 'Wrong-pw1!')
    do_login(c, u)
    c.post('/api/auth/logout', json={})
    raw_lag = setting('parse.self_watch_lag_sec')   # 되돌릴 때 원래 JSON 값 그대로 (5 → 5.0 이 되지 않게)
    lag = float(raw_lag)
    db.execute("UPDATE system_setting SET setting_value='0'::jsonb WHERE setting_key='parse.self_watch_lag_sec'")
    settings.clear_cache()
    try:
        watch.run()
    finally:
        db.execute("UPDATE system_setting SET setting_value=%s::jsonb WHERE setting_key='parse.self_watch_lag_sec'", (json.dumps(raw_lag),))
        settings.clear_cache()
    rows = db.execute("SELECT history_id FROM login_history WHERE input_login_id=%s ORDER BY history_id", (u['login_id'],)).fetchall()
    got = [e['event_type_code'] for e in evs(db, 'login_history', [r['history_id'] for r in rows])]
    assert got == ['siren_login_failed', 'siren_login_success', 'siren_logout']


# ───────── 내부 대상 보호 (Q16) ─────────

@pytest.fixture
def internal(watch, db, logged):
    lh(db, 'int_' + uuid.uuid4().hex[:6], 'FAIL', 'NO_USER')
    watch.run()
    name = setting('parse.self_target_name')
    row = db.execute('SELECT target_id FROM collect_target WHERE name=%s AND deleted_at IS NULL', (name,)).fetchone()
    return logged[0], name, row['target_id']


def test_internal_target_hidden_from_collect_screens(internal):
    client, name, tid = internal
    assert tid not in [t['target_id'] for t in client.get('/api/collect-targets').json]
    assert tid not in [t['target_id'] for t in client.get('/api/collect/stats').json]
    opts = client.get('/api/logs/targets').json
    assert tid in [t['target_id'] for t in opts] and name in [t['name'] for t in opts]


def test_internal_target_cannot_be_changed(internal, db):
    client, name, tid = internal
    body = {'name': name, 'ip_address': '127.0.0.1', 'log_type_code': 'AUTH', 'collect_method': 'FILE_UPLOAD'}
    assert client.put(f'/api/collect-targets/{tid}', json=body | {'description': 'x'}).status_code == 400
    assert client.put(f'/api/collect-targets/{tid}', json=body | {'name': 'renamed-' + uuid.uuid4().hex[:6]}).status_code == 400
    assert client.delete(f'/api/collect-targets/{tid}').status_code == 400
    r = client.post(f'/api/collect-targets/{tid}/uploads', data={'file': (io.BytesIO(b'x ' + uuid.uuid4().bytes), 'a.log')},
                    content_type='multipart/form-data', headers={'Origin': 'http://localhost'})
    assert r.status_code == 400
    row = db.execute('SELECT name, deleted_at FROM collect_target WHERE target_id=%s', (tid,)).fetchone()
    assert row['name'] == name and row['deleted_at'] is None


def test_cannot_register_or_rename_to_internal_name(internal, db):
    client, name, _ = internal
    t = mk_target(db)
    other = {'name': name, 'ip_address': t['ip'], 'log_type_code': 'AUTH', 'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'}
    assert client.post('/api/collect-targets', json=other).status_code == 400
    assert client.put(f"/api/collect-targets/{t['target_id']}", json=other).status_code == 400
    assert db.execute('SELECT count(*) AS n FROM collect_target WHERE name=%s AND deleted_at IS NULL', (name,)).fetchone()['n'] == 1

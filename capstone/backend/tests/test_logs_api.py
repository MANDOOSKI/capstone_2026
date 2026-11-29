"""로그 조회 API (/api/logs/*). 데이터는 DB 에 직접 만든다 (파서와 독립)."""
import json
import uuid
from datetime import datetime, timedelta

import pytest

from conftest import do_login, mk_target, setting
from logsupport import UTC, iso_z, mk_event, mk_raw, mk_result, window


def G(client, path, **q):
    return client.get('/api/logs' + path, query_string=q)


def u():
    return uuid.uuid4().hex[:10]


# ───────── 공통: 기간 · 로그인 ─────────

@pytest.mark.parametrize('path', ['/raw', '/events', '/parse-failures', '/parse-results'])
def test_period_required_and_validated(logged, path):  # No 56
    client, _ = logged
    assert G(client, path).status_code == 400
    w = window()
    assert G(client, path, **{'from': w['from']}).status_code == 400
    assert G(client, path, **{'to': w['to']}).status_code == 400
    assert G(client, path, **{'from': w['to'], 'to': w['from']}).status_code == 400
    assert G(client, path, **{'from': 'garbage', 'to': w['to']}).status_code == 400
    assert G(client, path, **{'from': '2026-13-40', 'to': '2026-13-41'}).status_code == 400
    assert G(client, path, **{'from': '2026-11-29T00:00:00', 'to': w['to']}).status_code == 400     # 시간대 없음
    assert G(client, path, **w).status_code == 200


def test_period_max_days_from_setting(logged):  # No 57
    client, _ = logged
    days = int(setting('ui.raw_search_max_days'))
    end = datetime.now(UTC)
    ok = {'from': iso_z(end - timedelta(days=days)), 'to': iso_z(end)}
    over = {'from': iso_z(end - timedelta(days=days, seconds=1)), 'to': iso_z(end)}
    assert G(client, '/raw', **ok).status_code == 200
    r = G(client, '/raw', **over)
    assert r.status_code == 400 and str(days) in r.json['error']
    # 날짜 형식(KST): 하루씩 days 개 = 통과, days + 1 개 = 400
    d = datetime.now(UTC).date()
    assert G(client, '/raw', **{'from': (d - timedelta(days=days - 1)).isoformat(), 'to': d.isoformat()}).status_code == 200
    assert G(client, '/raw', **{'from': (d - timedelta(days=days)).isoformat(), 'to': d.isoformat()}).status_code == 400


@pytest.mark.parametrize('path', ['/raw', '/events', '/parse-failures', '/parse-results', '/rules', '/event-types',
                                  '/parser/status'])
def test_requires_login(client, path):
    assert client.get('/api/logs' + path, query_string=window()).status_code == 401


# ───────── 원본 목록 ─────────

def test_raw_filters_and_fields(logged, db):  # No 58-60
    client, _ = logged
    a, b = mk_target(db), mk_target(db, log_type='WEB')
    ra = mk_raw(db, a, 'alpha ' + u(), status='SUCCESS')
    mk_raw(db, a, 'beta ' + u(), status='FAIL')
    mk_raw(db, b, 'gamma ' + u(), status='PENDING')
    w = window()
    r = G(client, '/raw', target_id=a['target_id'], **w).json
    assert r['total'] == 2 and {x['target_id'] for x in r['content']} == {a['target_id']}
    first = r['content'][0]
    assert first['target_name'] == a['name'] and first['sender_ip'] == a['ip'] and first['log_type_code'] == 'AUTH'
    assert set(first) >= {'raw_log_id', 'received_at', 'target_id', 'target_name', 'log_type_code', 'sender_ip',
                          'parse_status', 'message', 'truncated'}
    assert [x['received_at'] for x in r['content']] == sorted((x['received_at'] for x in r['content']), reverse=True)
    assert G(client, '/raw', target_id=a['target_id'], parse_status='FAIL', **w).json['total'] == 1
    assert G(client, '/raw', target_id=b['target_id'], log_type='WEB', **w).json['total'] == 1
    assert G(client, '/raw', target_id=b['target_id'], log_type='AUTH', **w).json['total'] == 0
    assert G(client, '/raw', parse_status='BOGUS', **w).status_code == 400
    assert G(client, '/raw', target_id='x', **w).status_code == 400
    # 상세 키 왕복: 목록의 received_at 을 그대로
    got = next(x for x in r['content'] if x['raw_log_id'] == ra[0])
    d = client.get(f"/api/logs/raw/{ra[0]}", query_string={'received_at': got['received_at']})
    assert d.status_code == 200 and d.json['raw_log_id'] == ra[0]


def test_keyword_is_literal(logged, db):  # No 61
    client, _ = logged
    t, tok = mk_target(db), u()
    msgs = {'pct': f'{tok} 100%done', 'x': f'{tok} 100Xdone', 'us': f'{tok} a_b', 'a-b': f'{tok} aXb',
            'bs': f'{tok} back\\slash', 'plain': f'{tok} backXslash'}
    for m in msgs.values():
        mk_raw(db, t, m)
    w = window()

    def q(s):
        return sorted(x['message'] for x in G(client, '/raw', target_id=t['target_id'], q=s, **w).json['content'])
    assert q(f'{tok} 100%') == [msgs['pct']]
    assert q('%') == [msgs['pct']]
    assert q('_') == [msgs['us']]
    assert q('a_b') == [msgs['us']]
    assert q('\\') == [msgs['bs']]
    assert q('back\\slash') == [msgs['bs']]
    assert len(q(tok)) == 6
    assert q(tok.upper()) == q(tok)                      # 대소문자 무시
    assert q("'; DROP TABLE raw_log; --") == []


def test_row_cap_and_paging(logged, db, app, monkeypatch):  # No 62 (상한)
    client, _ = logged
    from config import Config
    assert G(client, '/raw', **window()).json['max_rows'] == Config.RAW_SEARCH_MAX_ROWS
    cap = 5
    monkeypatch.setitem(app.config, 'RAW_SEARCH_MAX_ROWS', cap)
    t = mk_target(db)
    for i in range(cap + 3):
        mk_raw(db, t, f'row {i} {u()}')
    r = G(client, '/raw', target_id=t['target_id'], **window()).json
    assert r['total'] == cap and r['capped'] is True and len(r['content']) == cap
    r2 = G(client, '/raw', target_id=t['target_id'], size=3, page=1, **window()).json
    assert len(r2['content']) == cap - 3 and r2['total'] == cap
    assert G(client, '/raw', target_id=t['target_id'], size=3, page=2, **window()).json['content'] == []
    assert G(client, '/raw', target_id=t['target_id'], size=100000, **window()).json['size'] == 200
    # 상한 미만이면 capped False
    t2 = mk_target(db)
    mk_raw(db, t2, 'only one')
    assert G(client, '/raw', target_id=t2['target_id'], **window()).json['capped'] is False


def test_preview_300(logged, db):  # No 62
    client, _ = logged
    t = mk_target(db)
    mk_raw(db, t, 'x' * 500)
    mk_raw(db, t, 'y' * 300)
    mk_raw(db, t, 'z' * 301)
    rows = G(client, '/raw', target_id=t['target_id'], **window()).json['content']
    by = {x['message'][0]: x for x in rows}
    assert len(by['x']['message']) == 300 and by['x']['truncated'] is True
    assert len(by['y']['message']) == 300 and by['y']['truncated'] is False
    assert by['z']['truncated'] is True
    assert all('raw_message' not in x for x in rows)


# ───────── 원본 상세 ─────────

def test_raw_detail_with_history_and_events(logged, db):  # No 63
    client, _ = logged
    t = mk_target(db)
    raw = mk_raw(db, t, 'detail ' + 'q' * 400, status='SUCCESS')
    mk_result(db, raw, 'FAIL', 'NO_MATCHING_RULE: x', attempt=1, age_sec=60)
    rule = db.execute("SELECT parse_rule_id, name FROM parse_rule ORDER BY priority LIMIT 1").fetchone()
    mk_result(db, raw, 'SUCCESS', None, attempt=2, rule_id=rule['parse_rule_id'], age_sec=30)
    ev = mk_event(db, t, raw)
    ts = G(client, '/raw', target_id=t['target_id'], **window()).json['content'][0]['received_at']
    d = client.get(f'/api/logs/raw/{raw[0]}', query_string={'received_at': ts}).json
    assert d['raw_message'] == 'detail ' + 'q' * 400                      # 상세는 전체 원문
    assert d['target_ip'] == t['ip'] and d['sender_ip'] == t['ip'] and d['parse_status'] == 'SUCCESS'
    assert [(x['attempt_no'], x['status']) for x in d['parse_results']] == [(1, 'FAIL'), (2, 'SUCCESS')]
    assert d['parse_results'][1]['rule_name'] == rule['name'] and d['parse_results'][0]['rule_name'] is None
    assert [e['event_id'] for e in d['events']] == [ev['event_id']]
    assert client.get(f'/api/logs/raw/{raw[0]}').status_code == 400
    assert client.get(f'/api/logs/raw/{raw[0]}', query_string={'received_at': 'x'}).status_code == 400
    assert client.get('/api/logs/raw/999999999', query_string={'received_at': ts}).status_code == 404
    other = (datetime.fromisoformat(ts.replace('Z', '+00:00')) - timedelta(seconds=1))
    assert client.get(f'/api/logs/raw/{raw[0]}', query_string={'received_at': iso_z(other)}).status_code == 404


# ───────── 이벤트 ─────────

def test_event_search_filters(logged, db):  # No 64-70
    client, _ = logged
    t = mk_target(db)
    raw = mk_raw(db, t, 'e', status='SUCCESS')
    tok = u()
    e1 = mk_event(db, t, raw, 'ssh_auth_failed', 'AUTH', source_ip='203.0.113.1', user_account='u1' + tok)
    e2 = mk_event(db, t, raw, 'ssh_auth_failed', 'AUTH', source_ip='203.0.113.2', user_account='u2' + tok, severity='HIGH')
    e3 = mk_event(db, t, raw, 'fw_blocked', 'NETWORK', source_ip='203.0.113.1', severity='LOW')
    w = window() | {'target_id': t['target_id']}

    def ids(**q):
        return sorted(x['event_id'] for x in G(client, '/events', **(w | q)).json['content'])
    assert ids() == sorted(x['event_id'] for x in (e1, e2, e3))
    assert ids(event_type='fw_blocked') == [e3['event_id']]
    assert ids(log_type='AUTH') == sorted([e1['event_id'], e2['event_id']])
    assert ids(source_ip='203.0.113.1') == sorted([e1['event_id'], e3['event_id']])
    assert ids(source_ip=' 203.0.113.2 ') == [e2['event_id']]
    assert ids(user='u1' + tok) == [e1['event_id']]
    assert ids(severity='HIGH') == [e2['event_id']]                        # 부여된 것만
    assert ids(severity='LOW') == [e3['event_id']]
    assert ids(severity='CRITICAL') == []
    assert G(client, '/events', **(w | {'severity': 'NOPE'})).status_code == 400
    assert G(client, '/events', **(w | {'source_ip': '999.1.1.1'})).status_code == 400
    r = G(client, '/events', **w).json
    assert r['total'] == 3
    ev = next(x for x in r['content'] if x['event_id'] == e2['event_id'])
    assert ev['event_type_name'] and ev['target_name'] == t['name'] and ev['source_ip'] == '203.0.113.2'
    assert ev['severity'] == 'HIGH' and ev['raw_log_id'] == raw[0]
    assert next(x for x in r['content'] if x['event_id'] == e1['event_id'])['severity'] is None
    t_old = G(client, '/events', **(w | {'size': 2})).json
    assert len(t_old['content']) == 2 and t_old['total'] == 3
    times = [x['event_time'] for x in r['content']]
    assert times == sorted(times, reverse=True)


def test_event_detail_side_by_side_raw(logged, db):  # No 71-73
    client, _ = logged
    t = mk_target(db)
    raw = mk_raw(db, t, 'raw original line ' + u(), status='SUCCESS')
    rule = db.execute("SELECT parse_rule_id, name FROM parse_rule ORDER BY priority LIMIT 1").fetchone()
    mk_result(db, raw, 'SUCCESS', None, rule_id=rule['parse_rule_id'])
    ev = mk_event(db, t, raw, user_account='bob', source_ip='203.0.113.9')
    row = G(client, '/events', target_id=t['target_id'], **window()).json['content'][0]
    d = client.get(f"/api/logs/events/{ev['event_id']}", query_string={'event_time': row['event_time']})
    assert d.status_code == 200
    j = d.json
    assert j['user_account'] == 'bob' and j['raw']['raw_message'].startswith('raw original line')
    assert j['raw']['sender_ip'] == t['ip'] and j['rule_name'] == rule['name'] and j['parse_rule_id'] == rule['parse_rule_id']
    assert 'normalized_json' in j and j['created_at']
    assert client.get(f"/api/logs/events/{ev['event_id']}").status_code == 400
    assert client.get('/api/logs/events/999999999', query_string={'event_time': row['event_time']}).status_code == 404


def test_event_detail_when_raw_deleted(logged, db):
    client, _ = logged
    t = mk_target(db)
    raw = mk_raw(db, t, 'gone', status='SUCCESS')
    ev = mk_event(db, t, raw)
    db.execute('DELETE FROM raw_log WHERE raw_log_id=%s AND received_at=%s', raw)
    row = G(client, '/events', target_id=t['target_id'], **window()).json['content'][0]
    d = client.get(f"/api/logs/events/{ev['event_id']}", query_string={'event_time': row['event_time']})
    assert d.status_code == 200 and d.json['raw'] is None and d.json['rule_name'] is None


# ───────── 파싱 실패 ─────────

def test_parse_failures_only_latest_attempt_fail(logged, db):  # No 79
    client, _ = logged
    t = mk_target(db)
    a = mk_raw(db, t, 'fail A', status='FAIL')
    mk_result(db, a, 'FAIL', 'NO_MATCHING_RULE: a')
    b = mk_raw(db, t, 'fail B', status='FAIL')
    mk_result(db, b, 'FAIL', 'TIME_FORMAT: b', attempt=1)
    c = mk_raw(db, t, 'fixed C', status='SUCCESS')                       # 1회차 FAIL, 2회차 SUCCESS -> 제외
    mk_result(db, c, 'FAIL', 'NO_MATCHING_RULE: c', attempt=1, age_sec=50)
    mk_result(db, c, 'SUCCESS', None, attempt=2, age_sec=10)
    d = mk_raw(db, t, 'again D', status='PENDING')                       # 재처리 대기: 최신 회차 FAIL
    mk_result(db, d, 'FAIL', 'NO_MATCHING_RULE: d', attempt=1)
    e = mk_raw(db, t, 'again E', status='FAIL')                          # 1회차 FAIL, 2회차 FAIL
    mk_result(db, e, 'FAIL', 'NO_MATCHING_RULE: e1', attempt=1, age_sec=50)
    mk_result(db, e, 'FAIL', 'MISSING_FIELD: e2', attempt=2, age_sec=10)
    mk_raw(db, t, 'ok F', status='SUCCESS')
    w = window() | {'target_id': t['target_id']}
    r = G(client, '/parse-failures', **w).json
    got = {x['raw_log_id']: x for x in r['content']}
    assert set(got) == {a[0], b[0], d[0], e[0]} and r['total'] == 4
    assert got[e[0]]['attempt_no'] == 2 and got[e[0]]['fail_reason'].startswith('MISSING_FIELD')
    assert got[a[0]]['truncated'] is False and 'failed_at' in got[a[0]]
    codes = {x['code']: x['n'] for x in r['reasons']}
    assert codes == {'NO_MATCHING_RULE': 2, 'TIME_FORMAT': 1, 'MISSING_FIELD': 1}
    only = G(client, '/parse-failures', **(w | {'fail_reason': 'TIME_FORMAT'})).json
    assert [x['raw_log_id'] for x in only['content']] == [b[0]]
    assert G(client, '/parse-failures', **(w | {'fail_reason': 'bad code!'})).status_code == 400
    assert G(client, '/parse-failures', **(w | {'fail_reason': "x'; --"})).status_code == 400
    assert G(client, '/parse-failures', **(w | {'target_id': 'abc'})).status_code == 400


# ───────── 재파싱 (Q5) ─────────

def _mk_failed(db, t, n=3):
    rows = []
    for i in range(n):
        r = mk_raw(db, t, f'fail {i} {u()}', status='FAIL')
        mk_result(db, r, 'FAIL', 'NO_MATCHING_RULE: x')
        rows.append(r)
    return rows


def _st(db, raw):
    return db.execute('SELECT parse_status FROM raw_log WHERE raw_log_id=%s AND received_at=%s', raw).fetchone()['parse_status']


def test_reparse_items_only_fail_to_pending(logged, db):  # No 80
    client, user = logged
    t = mk_target(db)
    failed = _mk_failed(db, t, 3)
    ok = mk_raw(db, t, 'ok row', status='SUCCESS')
    pend = mk_raw(db, t, 'pend row', status='PENDING')
    items = [{'raw_log_id': r[0], 'received_at': iso_z(r[1])} for r in failed + [ok, pend]]
    r = client.post('/api/logs/reparse', json={'items': items})
    assert r.status_code == 200 and r.json['requested'] == 3                 # FAIL 3건만
    assert [_st(db, x) for x in failed] == ['PENDING'] * 3
    assert _st(db, ok) == 'SUCCESS' and _st(db, pend) == 'PENDING'
    a = db.execute("SELECT * FROM admin_audit_log WHERE action='REPARSE' AND user_id=%s ORDER BY audit_id DESC LIMIT 1",
                   (user['user_id'],)).fetchone()
    assert a and a['after_value']['count'] == 3 and a['target_table'] == 'raw_log' and '3' in a['summary']
    # 이미 PENDING 이므로 다시 요청하면 0건
    assert client.post('/api/logs/reparse', json={'items': items}).json['requested'] == 0


def test_reparse_by_condition(logged, db):  # No 80
    client, _ = logged
    t, other = mk_target(db), mk_target(db)
    mine = _mk_failed(db, t, 2)
    theirs = _mk_failed(db, other, 1)
    ok = mk_raw(db, t, 'fine', status='SUCCESS')
    body = window() | {'target_id': t['target_id']}
    r = client.post('/api/logs/reparse', json=body)
    assert r.status_code == 200 and r.json['requested'] == 2
    assert [_st(db, x) for x in mine] == ['PENDING', 'PENDING'] and _st(db, theirs[0]) == 'FAIL' and _st(db, ok) == 'SUCCESS'
    # 사유 코드 조건
    f = _mk_failed(db, t, 1)
    mk_result(db, f[0], 'FAIL', 'TIME_FORMAT: z', attempt=2)
    assert client.post('/api/logs/reparse', json=body | {'fail_reason': 'NO_MATCHING_RULE'}).json['requested'] == 0
    assert client.post('/api/logs/reparse', json=body | {'fail_reason': 'TIME_FORMAT'}).json['requested'] == 1


def test_reparse_limit_exceeded_400(logged, db):  # No 80 (parse.retry_max_rows)
    client, _ = logged
    t = mk_target(db)
    rows = _mk_failed(db, t, 3)
    old = db.execute("SELECT setting_value FROM system_setting WHERE setting_key='parse.retry_max_rows'").fetchone()['setting_value']
    from services import settings
    try:
        db.execute("UPDATE system_setting SET setting_value='2'::jsonb WHERE setting_key='parse.retry_max_rows'")
        settings.clear_cache()
        r = client.post('/api/logs/reparse', json=window() | {'target_id': t['target_id']})
        assert r.status_code == 400 and '2' in r.json['error']
        assert [_st(db, x) for x in rows] == ['FAIL'] * 3                       # 하나도 바뀌지 않음
        items = [{'raw_log_id': x[0], 'received_at': iso_z(x[1])} for x in rows]
        assert client.post('/api/logs/reparse', json={'items': items}).status_code == 400
        assert client.post('/api/logs/reparse', json={'items': items[:2]}).status_code == 200
    finally:
        db.execute("UPDATE system_setting SET setting_value=%s::jsonb WHERE setting_key='parse.retry_max_rows'",
                   (json.dumps(old),))
        settings.clear_cache()


@pytest.mark.parametrize('body', [{'items': []}, {'items': 'x'}, {'items': [{'raw_log_id': 'a'}]},
                                  {'items': [{'raw_log_id': 1, 'received_at': 'nope'}]}, [], {}])
def test_reparse_bad_input_400(logged, body):
    client, _ = logged
    assert client.post('/api/logs/reparse', json=body).status_code == 400


def test_reparse_roles(app, mk_user, db):
    t = mk_target(db)
    rows = _mk_failed(db, t, 1)
    items = [{'raw_log_id': rows[0][0], 'received_at': iso_z(rows[0][1])}]
    v = app.test_client()
    do_login(v, mk_user('VIEWER'))
    assert v.post('/api/logs/reparse', json={'items': items}).status_code == 403
    assert _st(db, rows[0]) == 'FAIL'
    an = app.test_client()
    do_login(an, mk_user('ANALYST'))
    assert an.post('/api/logs/reparse', json={'items': items}).status_code == 200
    assert _st(db, rows[0]) == 'PENDING'
    assert app.test_client().post('/api/logs/reparse', json={'items': items}).status_code == 401


# ───────── 변환 결과 요약 ─────────

def test_parse_results_summary_and_filters(logged, db):  # No 84-85
    client, _ = logged
    t = mk_target(db)
    rid = db.execute(
        "INSERT INTO parse_rule (name, category, log_type_code, match_pattern, extract_pattern, field_mapping, "
        "event_type_code, is_active) VALUES (%s,'SYSTEM_EVENT','AUTH','a','a','{}'::jsonb,'syslog_generic',false) "
        "RETURNING parse_rule_id", ('T-' + u(),)).fetchone()['parse_rule_id']
    for st, reason in (('SUCCESS', None), ('SUCCESS', None), ('FAIL', 'MISSING_FIELD: m')):
        raw = mk_raw(db, t, 'row ' + u(), status=st)
        mk_result(db, raw, st, reason, rule_id=rid)
    w = window()
    r = G(client, '/parse-results', rule_id=rid, **w).json
    assert r['total'] == 3 and len(r['content']) == 3
    mine = next(x for x in r['summary']['by_rule'] if x['parse_rule_id'] == rid)
    assert (mine['success'], mine['fail']) == (2, 1)                            # 요약은 결과 · 규칙 조건과 무관
    assert r['summary']['success'] >= 2 and r['summary']['fail'] >= 1
    only_fail = G(client, '/parse-results', rule_id=rid, status='FAIL', **w).json
    assert only_fail['total'] == 1 and only_fail['content'][0]['fail_reason'].startswith('MISSING_FIELD')
    assert only_fail['content'][0]['rule_name'] and only_fail['content'][0]['target_name'] == t['name']
    assert G(client, '/parse-results', status='MAYBE', **w).status_code == 400
    page = G(client, '/parse-results', rule_id=rid, size=2, page=1, **w).json
    assert len(page['content']) == 1 and page['total'] == 3
    assert G(client, '/parse-results', rule_id='x', **w).status_code == 400


# ───────── 규칙 · 코드 · 파서 상태 ─────────

def test_rules_read_only(logged):  # Q3
    client, _ = logged
    rules = client.get('/api/logs/rules').json
    assert len(rules) >= 20
    pr = [r['priority'] for r in rules]
    assert pr == sorted(pr)
    assert set(rules[0]) >= {'parse_rule_id', 'name', 'category', 'match_pattern', 'extract_pattern', 'is_active'}
    rid = rules[0]['parse_rule_id']
    for call in (lambda: client.post('/api/logs/rules', json={}), lambda: client.put(f'/api/logs/rules/{rid}', json={}),
                 lambda: client.delete(f'/api/logs/rules/{rid}'), lambda: client.patch(f'/api/logs/rules/{rid}', json={})):
        assert call().status_code in (404, 405)


def test_event_types_list(logged):
    client, _ = logged
    codes = {e['event_type_code'] for e in client.get('/api/logs/event-types').json}
    assert {'ssh_auth_failed', 'ssh_invalid_user', 'pam_auth_failure', 'syslog_generic', 'siren_login_failed',
            'siren_account_locked', 'fw_blocked', 'http_access'} <= codes


def test_parser_status(logged, db):  # No 81-83
    client, _ = logged
    stale = int(setting('parse.heartbeat_stale_sec'))

    def put(msg, age):
        db.execute(
            """
            INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
            VALUES ('PARSER', '파서', 'UP', 't', %s, now() - make_interval(secs => %s))
            ON CONFLICT (service_code) DO UPDATE SET message = EXCLUDED.message, last_heartbeat_at = EXCLUDED.last_heartbeat_at,
                   status = EXCLUDED.status
            """, (msg, age))
    db.execute("DELETE FROM service_status WHERE service_code='PARSER'")
    r = client.get('/api/logs/parser/status').json
    assert r['stale_sec'] == stale and r['parser']['alive'] is False and r['parser']['status'] is None
    put('{"processed_total": 7}', 0)
    r = client.get('/api/logs/parser/status').json['parser']
    assert r['alive'] is True and r['message'] == {'processed_total': 7} and r['status'] == 'UP'
    put('{}', stale + 10)
    assert client.get('/api/logs/parser/status').json['parser']['alive'] is False
    for broken in ('not json{', '[1]', ''):
        put(broken, 0)
        r = client.get('/api/logs/parser/status')
        assert r.status_code == 200 and r.json['parser']['message'] == {}

"""로그 조회 API 신규 동작: VIEWER 원문 숨김(Q15) · 규칙 패턴 숨김 · 쿼리 시간 상한 · 페이지 범위 상한."""
import uuid

import pytest

import routes.logs as rl
from config import Config
from conftest import do_login, mk_target
from logsupport import iso_z, mk_event, mk_raw, mk_result, window


def G(client, path, **q):
    return client.get('/api/logs' + path, query_string=q)


def login_as(app, mk_user, role):
    c = app.test_client()
    do_login(c, mk_user(role))
    return c


@pytest.fixture
def seeded(db):
    """원본 + 성공 결과 + 이벤트 + 실패 원본"""
    t = mk_target(db)
    tok = uuid.uuid4().hex[:8]
    raw = mk_raw(db, t, f'secret raw line {tok} Invalid user hunter2', status='SUCCESS')
    rule = db.execute('SELECT parse_rule_id FROM parse_rule ORDER BY priority LIMIT 1').fetchone()
    mk_result(db, raw, 'SUCCESS', None, rule_id=rule['parse_rule_id'])
    ev = mk_event(db, t, raw, 'ssh_invalid_user', source_ip='203.0.113.9', user_account='hunter2')
    ev_ok = mk_event(db, t, raw, 'sudo_exec', log_type='AUTH', source_ip='203.0.113.9', user_account='alice')
    failed = mk_raw(db, t, f'failed line {tok}', status='FAIL')
    mk_result(db, failed, 'FAIL', 'NO_MATCHING_RULE: x')
    return {'t': t, 'raw': raw, 'ev': ev, 'ev_ok': ev_ok, 'failed': failed, 'tok': tok}


# ───────── 원문 숨김 (Q15) ─────────

def test_viewer_raw_list_masked_but_metadata_visible(app, mk_user, seeded, logged):
    v = login_as(app, mk_user, 'VIEWER')
    t = seeded['t']
    r = G(v, '/raw', target_id=t['target_id'], **window())
    assert r.status_code == 200 and r.json['total'] == 2
    for x in r.json['content']:
        assert x['message'] is None and x['masked'] is True and x['truncated'] is False
        assert x['target_name'] == t['name'] and x['parse_status'] and x['raw_log_id'] and x['received_at']
    a = G(logged[0], '/raw', target_id=t['target_id'], **window()).json
    assert all(x['masked'] is False and x['message'] for x in a['content'])


@pytest.mark.parametrize('role', ['ADMIN', 'ANALYST'])
def test_admin_analyst_see_raw(app, mk_user, seeded, role):
    c = login_as(app, mk_user, role)
    t = seeded['t']
    raw = seeded['raw']
    r = G(c, '/raw', target_id=t['target_id'], **window()).json['content']
    assert all(x['masked'] is False for x in r)
    ts = next(x['received_at'] for x in r if x['raw_log_id'] == raw[0])
    d = c.get(f'/api/logs/raw/{raw[0]}', query_string={'received_at': ts}).json
    assert d['masked'] is False and d['raw_message'].startswith('secret raw line')
    assert G(c, '/raw', target_id=t['target_id'], q=seeded['tok'], **window()).status_code == 200


def test_viewer_raw_detail_masked(app, mk_user, seeded, logged):
    v = login_as(app, mk_user, 'VIEWER')
    raw = seeded['raw']
    ts = next(x['received_at'] for x in G(logged[0], '/raw', target_id=seeded['t']['target_id'], **window()).json['content']
              if x['raw_log_id'] == raw[0])
    d = v.get(f'/api/logs/raw/{raw[0]}', query_string={'received_at': ts}).json
    assert d['raw_message'] is None and d['masked'] is True
    assert d['parse_results'] and d['events'] and d['target_name'] and d['parse_status']       # 메타데이터는 보임


def test_viewer_cannot_search_raw_text(app, mk_user, seeded):
    v = login_as(app, mk_user, 'VIEWER')
    t = seeded['t']
    assert G(v, '/raw', target_id=t['target_id'], q=seeded['tok'], **window()).status_code == 403
    assert G(v, '/raw', target_id=t['target_id'], q='zzz-no-such-text', **window()).status_code == 403   # 결과 유무로 추측 불가
    assert G(v, '/raw', target_id=t['target_id'], **window()).status_code == 200


def test_viewer_parse_failures_and_results_masked(app, mk_user, seeded):
    v = login_as(app, mk_user, 'VIEWER')
    t = seeded['t']
    r = G(v, '/parse-failures', target_id=t['target_id'], **window()).json
    assert r['total'] == 1 and r['content'][0]['message'] is None and r['content'][0]['masked'] is True
    assert r['content'][0]['fail_reason'] and r['reasons']
    r = G(v, '/parse-results', **window()).json
    assert r['content'] and all(x['message'] is None and x['masked'] is True for x in r['content'])


def test_viewer_event_detail_masked(app, mk_user, seeded, logged):
    v = login_as(app, mk_user, 'VIEWER')
    t, ev = seeded['t'], seeded['ev_ok']
    row = next(x for x in G(logged[0], '/events', target_id=t['target_id'], **window()).json['content']
               if x['event_id'] == ev['event_id'])
    j = v.get(f"/api/logs/events/{ev['event_id']}", query_string={'event_time': row['event_time']}).json
    assert j['raw'] is None and j['normalized_json'] is None and j['masked'] is True
    assert j['event_type_code'] == 'sudo_exec' and j['source_ip'] == '203.0.113.9'          # 정규화 필드는 보임
    a = logged[0].get(f"/api/logs/events/{ev['event_id']}", query_string={'event_time': row['event_time']}).json
    assert a['masked'] is False and a['raw']['raw_message'] and a['normalized_json'] is not None


def test_viewer_event_list_hides_login_failure_accounts_and_limits_extra(app, mk_user, seeded, logged, db):
    t = seeded['t']
    raw = mk_raw(db, t, 'x', status='SUCCESS')
    mk_event(db, t, raw, 'siren_login_failed', user_account='admin', source_ip='127.0.0.1')
    db.execute("UPDATE normalized_event SET extra = %s::jsonb WHERE raw_log_id=%s AND raw_received_at=%s",
               ('{"reason": "BAD_PASSWORD", "claimed_time": "2020-01-01T00:00:00Z", "password_guess": "hunter2"}', *raw))
    v = login_as(app, mk_user, 'VIEWER')
    w = window() | {'target_id': t['target_id']}
    vr, ar = G(v, '/events', **w).json['content'], G(logged[0], '/events', **w).json['content']
    by_v = {x['event_id']: x for x in vr}
    by_a = {x['event_id']: x for x in ar}
    assert set(by_v) == set(by_a)
    for eid, a in by_a.items():
        x = by_v[eid]
        assert set(x['extra']) <= set(a['extra'])                                   # VIEWER 의 extra 는 허용 키만 (부분집합)
        assert 'password_guess' not in x['extra']
        if set(a['extra']) - set(x['extra']):
            assert x['extra_masked'] is True
        assert a.get('extra_masked') is None and a.get('user_masked') is None             # ADMIN 은 가리지 않음
        if a['event_type_code'] in ('ssh_invalid_user', 'siren_login_failed'):
            assert x['user_account'] is None and a['user_account'] and x['user_masked'] is True   # 로그인 실패 계열 아이디는 가림
        if a['event_type_code'] == 'sudo_exec':
            assert x['user_account'] == a['user_account'] == 'alice'


def test_rules_patterns_hidden_from_viewer(app, mk_user):
    for role, shown in (('ADMIN', True), ('ANALYST', True), ('VIEWER', False)):
        c = login_as(app, mk_user, role)
        rules = c.get('/api/logs/rules').json
        assert len(rules) >= 20 and rules[0]['name'] and 'priority' in rules[0]
        for k in ('match_pattern', 'extract_pattern'):
            assert (k in rules[0]) is shown, (role, k)
        assert 'program_pattern' not in rules[0] or shown


# ───────── 페이지 범위 · 쿼리 시간 상한 ─────────

MAX_OFFSET = 10 ** 6


@pytest.mark.parametrize('path', ['/raw', '/events', '/parse-failures', '/parse-results'])
def test_page_offset_limit(logged, path):
    client, _ = logged
    w = window()
    assert G(client, path, page=MAX_OFFSET // 10 + 1, size=10, **w).status_code == 400
    assert G(client, path, page=MAX_OFFSET // 10, size=10, **w).status_code == 200       # 정확히 상한은 통과
    assert G(client, path, page=5000, size=1000, **w).status_code in (200, 400)
    assert G(client, path, page=MAX_OFFSET, size=2, **w).status_code == 400


def test_collect_pages_share_limit(logged):
    client, _ = logged
    assert client.get('/api/collect/jobs', query_string={'page': MAX_OFFSET, 'size': 2}).status_code == 400
    assert client.get('/api/collect/errors', query_string={'page': MAX_OFFSET, 'size': 2}).status_code == 400
    assert client.get('/api/collect/jobs', query_string={'page': 1, 'size': 5}).status_code == 200


def test_event_list_has_cap_fields(logged, db):
    client, _ = logged
    r = G(client, '/events', **window()).json
    assert r['max_rows'] == Config.RAW_SEARCH_MAX_ROWS and r['capped'] in (True, False)


def test_events_capped_with_small_limit(logged, db, app, monkeypatch):
    client, _ = logged
    monkeypatch.setitem(app.config, 'RAW_SEARCH_MAX_ROWS', 3)
    t = mk_target(db)
    raw = mk_raw(db, t, 'e', status='SUCCESS')
    for _ in range(5):
        mk_event(db, t, raw)
    r = G(client, '/events', target_id=t['target_id'], **window()).json
    assert r['total'] == 3 and r['capped'] is True and len(r['content']) == 3


def test_limit_time_sets_statement_timeout(app):
    from database.db import get_db
    q = "SELECT extract(epoch from current_setting('statement_timeout')::interval) * 1000 AS ms"
    with app.test_request_context('/api/logs/raw'):
        conn = get_db()
        before = float(conn.execute(q).fetchone()['ms'])
        rl.limit_time(conn)
        assert float(conn.execute(q).fetchone()['ms']) == float(app.config['LOGS_QUERY_TIMEOUT_MS'])
        conn.rollback()                                              # 트랜잭션 로컬: 끝나면 원래 값
        assert float(conn.execute(q).fetchone()['ms']) == before


def test_query_timeout_returns_400(logged, monkeypatch):
    client, _ = logged

    def slow_limit(conn):
        conn.execute("SELECT set_config('statement_timeout', '20', true)")
        conn.execute('SELECT pg_sleep(1)')                           # 상한을 넘기는 쿼리
    monkeypatch.setattr(rl, 'limit_time', slow_limit)
    r = G(client, '/raw', **window())
    assert r.status_code == 400 and '시간' in r.json['error']
    r = G(client, '/events', **window())
    assert r.status_code == 400
    monkeypatch.undo()
    assert G(client, '/raw', **window()).status_code == 200            # 이후 요청은 정상 (연결 상태 오염 없음)


def test_viewer_cannot_filter_events_by_user(app, mk_user, seeded, logged):
    v = login_as(app, mk_user, 'VIEWER')
    w = window() | {'target_id': seeded['t']['target_id']}
    assert G(v, '/events', user='hunter2', **w).status_code == 403              # 결과 유무로 아이디를 추측하지 못하게
    assert G(v, '/events', **w).status_code == 200
    assert G(logged[0], '/events', user='hunter2', **w).status_code == 200

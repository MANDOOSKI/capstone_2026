"""영역 6 통합 대시보드: 집계 + 실시간 경계 · 집계 멱등 · 백필 · 집계 실패 격리 · 기간 검증 · VIEWER 가림 ·
화면 설정(허용 목록 · 부분 수정 · 사용자 분리 · 401) · 내부 대상 제외 · 조회 시간 상한."""
from datetime import timedelta

import pytest

import run
from conftest import do_login, mk_target, setting
from database.db import connect
from detectsupport import cur, env, ev, mk_rule, override, threats_of, uid  # noqa: F401
from logsupport import mk_event, mk_raw
from services import dashboard, detect
from services.common import KST, now_utc

_c = connect(run.app.config)
HAS_TABLES = _c.execute("SELECT to_regclass('stat_hour_state') IS NOT NULL AND to_regclass('user_preference') "
                        "IS NOT NULL AS b").fetchone()['b']
_c.close()
needs_tables = pytest.mark.skipif(not HAS_TABLES, reason='database/11_dashboard.sql 미적용 (init_db.sh 로 적용 필요)')


def as_role(app, mk_user, role):
    u = mk_user(role)
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    return c, u


@pytest.fixture(autouse=True)
def _away_from_hour_boundary():
    """정각 30초 안이면 정각이 지나길 기다렸다가 시작한다 (test_dashboard2.py 와 같음). 시험 중간에 정각을 넘으면
    24h · 7d 창과 '현재 시각 칸'이 밀려 전후 비교가 어긋난다."""
    import time as _t
    n = now_utc()
    left = 3600 - (n.minute * 60 + n.second + n.microsecond / 1e6)
    if left < 30:
        _t.sleep(left + 1)


def put(db, t, at, created_ago=3600, **kw):
    """원본 로그 + 정규화 이벤트 1건. created_ago: 만든 시각을 과거로 (늦은 이벤트로 잡히지 않게)."""
    raw = mk_raw(db, t, 'e ' + uid(), received_at=at)
    e = mk_event(db, t, raw, event_time=at, **kw)
    if created_ago:
        db.execute('UPDATE normalized_event SET created_at = now() - make_interval(secs => %s) '
                   'WHERE event_id = %s AND event_time = %s', (created_ago, e['event_id'], e['event_time']))
    return e


def stat_n(db, target_id, bucket):
    return db.execute('SELECT coalesce(sum(event_count), 0)::int AS n FROM stat_event_hourly '
                      'WHERE target_id = %s AND bucket_hour = %s', (target_id, bucket)).fetchone()['n']


def norm(d):
    return {k: d[k] for k in ('collect', 'events', 'trend', 'attack_types')}


@pytest.fixture(autouse=True)
def _no_cache(override):
    """결과 캐시를 끈다 (데이터를 바꾼 뒤 바로 다시 읽음)."""
    override('dashboard.cache_sec', 0)
    dashboard.clear_cache()


def reset_state(db):
    if HAS_TABLES:
        db.execute('DELETE FROM stat_hour_state')
        db.execute('DELETE FROM parse_cursor WHERE name = %s', (dashboard.DIRTY_CURSOR,))


@pytest.fixture
def stat(db, override):
    """집계 설정: 지연 0 · 백필 3시간(24h 화면보다 짧게: 백필 밖은 실시간) · 상위 50건 · 회차 제한 없음.
    집계 상태는 지운 상태로 시작하고 끝나면 지운다 (siren_test 전용)."""
    override('dashboard.stat_lag_sec', 0)
    override('dashboard.stat_backfill_hours', 3)
    override('dashboard.top_limit', 50)
    override('dashboard.stat_hours_per_tick', 1000)
    override('dashboard.stat_tick_budget_ms', 600000)
    # 늦은 이벤트 찾기: 여유 0 + 워터마크 없음(= 지금부터) → 다른 테스트가 방금 넣은 이벤트로 시각이 되돌려지지 않는다
    override('dashboard.stat_dirty_margin_sec', 0)
    reset_state(db)
    yield
    reset_state(db)


def aggregate(app):
    c = connect(app.config)
    try:
        return dashboard.aggregate_pending(c)
    finally:
        c.close()


def snap(client, period='24h'):
    r = client.get(f'/api/dashboard?period={period}')
    assert r.status_code == 200, r.json
    return r.json


def target_count(d, target_id):
    return next((x['count'] for x in d['collect']['by_target'] if x['target_id'] == target_id), None)


def point(d, t):
    iso = t.astimezone(KST).isoformat()
    return next(p['count'] for p in d['trend']['points'] if p['t'] == iso)


def attack(d, name):
    return next((x['count'] for x in d['attack_types'] if x['attack_type'] == name), 0)


# ───────── 집계 + 실시간 경계 ─────────

@needs_tables
def test_counts_across_stat_and_live_boundary(stat, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    t = mk_target(db, active=False)
    now = now_utc()
    past = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
    for at in (past + timedelta(minutes=10), past + timedelta(minutes=50)):
        put(db, t, at, severity='HIGH')                                    # ssh_auth_failed → SSH 반복 인증 시도
    put(db, t, now, created_ago=0, event_type='ssh_login_success')         # 등급 없음 → 전체 건수에만
    put(db, t, now, created_ago=0, severity='LOW')

    live = snap(ad)                       # 집계 상태 없음 → 전부 원본 실시간
    assert target_count(live, t['target_id']) == 4
    assert aggregate(app) == 3            # 백필 3시간 (끝난 시각만)
    assert stat_n(db, t['target_id'], past) == 2
    state = db.execute('SELECT bucket_hour FROM stat_hour_state WHERE aggregated_at IS NOT NULL ORDER BY 1').fetchall()
    assert [r['bucket_hour'] for r in state] == [past - timedelta(hours=1), past, past + timedelta(hours=1)]
    after = snap(ad)                      # 지난 시각은 집계, 현재 시각은 실시간 — 같은 결과 (두 번 세지 않음)
    assert norm(after) == norm(live)


@needs_tables
def test_aggregation_idempotent_and_backfill(stat, db, app):
    t = mk_target(db, active=False)
    past = now_utc().replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    put(db, t, past + timedelta(minutes=5), severity='MEDIUM')
    assert aggregate(app) == 3
    state = db.execute('SELECT bucket_hour FROM stat_hour_state WHERE aggregated_at IS NOT NULL ORDER BY 1').fetchall()
    assert [r['bucket_hour'] for r in state] == [past - timedelta(hours=2), past - timedelta(hours=1), past]
    assert aggregate(app) == 0            # 새로 끝난 시간 없음

    def rows():
        return db.execute('SELECT target_id, event_type_code, severity, event_count FROM stat_event_hourly '
                          'WHERE bucket_hour = %s ORDER BY 1, 2, 3', (past,)).fetchall()
    first = rows()
    assert {'target_id': t['target_id'], 'event_type_code': 'ssh_auth_failed', 'severity': 'MEDIUM', 'event_count': 1} in first
    c = connect(app.config)
    try:
        assert dashboard.rebuild(c, past, past + timedelta(hours=1)) == 1
        dashboard.rebuild(c, past, past + timedelta(hours=1))
    finally:
        c.close()
    assert rows() == first
    raw_n = db.execute('SELECT raw_log_count FROM stat_raw_hourly WHERE bucket_hour = %s AND target_id = %s',
                       (past, t['target_id'])).fetchone()['raw_log_count']
    assert raw_n == 1


# ───────── 집계 실패 격리 ─────────

def test_aggregation_failure_does_not_break_detection(env, db, cfg, monkeypatch):
    import detector.__main__ as dm

    def boom(conn, stop=None):
        raise RuntimeError('stat down')
    monkeypatch.setattr(dashboard, 'aggregate_pending', boom)
    assert dashboard.aggregate_safe(cfg) is None          # 예외를 내지 않는다
    tgt = mk_target(db, active=False)
    rid = mk_rule(db, method='CONDITION', severity='LOW')
    ev(db, tgt, source_ip='198.18.250.1')
    status = dm.Status()
    dm.tick(detect.DetectionEngine(cfg, cfg['DETECTION_BATCH_SIZE']), cfg, status, None)
    assert status.get()[0] == 'UP' and len(threats_of(db, rid)) == 1


# ───────── 기간 · 권한 · 가림 ─────────

def test_period_validation_and_anonymous(app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert an.get('/api/dashboard?period=2h').status_code == 400
    anon = app.test_client()
    assert anon.get('/api/dashboard').status_code == 401
    assert anon.get('/api/dashboard/preferences').status_code == 401
    assert anon.put('/api/dashboard/preferences', json={'period': '7d'}).status_code == 401


@needs_tables
@pytest.mark.parametrize('period,unit,n', [('1h', '5m', 12), ('24h', '1h', 24), ('7d', '1h', 168)])
def test_periods_shape(app, mk_user, period, unit, n):
    an, _ = as_role(app, mk_user, 'ANALYST')
    d = snap(an, period)
    assert d['period'] == period and d['trend']['unit'] == unit and len(d['trend']['points']) == n
    assert all(p['t'].endswith('+09:00') for p in d['trend']['points'])
    assert (d['trend_daily'] is None) == (period != '7d')
    if period == '7d':
        assert sum(x['count'] for x in d['trend_daily']) == sum(p['count'] for p in d['trend']['points'])
    assert d['refresh_sec'] >= int(setting('dashboard.refresh_min_sec'))
    assert set(d['events']['by_severity']) == {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'}
    assert {'new_count'} == set(d['alerts'])


@needs_tables
def test_viewer_sees_no_accounts(env, db, cfg, app, mk_user):
    tgt = mk_target(db, active=False)
    secret = 'acct-' + uid()
    mk_rule(db, method='CONDITION', event_type='ssh_login_success', severity='HIGH')
    ev(db, tgt, event_type='ssh_login_success', source_ip='198.18.250.2', user_account=secret)
    assert detect.run_once(cfg)['created'] == 1
    ad, _ = as_role(app, mk_user, 'ADMIN')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    a = next(x for x in snap(ad)['recent_threats'] if x['user_account'] == secret)
    assert a['user_masked'] is False and a['source_ip'] == '198.18.250.2'
    v = snap(vw)
    item = next(x for x in v['recent_threats'] if x['threat_id'] == a['threat_id'])
    assert item['user_account'] is None and item['user_masked'] is True and item['source_ip'] == '198.18.250.2'
    assert secret not in str(v)


@needs_tables
def test_internal_target_excluded(db, app, mk_user):
    name = setting('parse.self_target_name')
    row = db.execute('SELECT * FROM collect_target WHERE name = %s', (name,)).fetchone()
    if row is None:
        pytest.skip('내부 수집 대상이 없음')
    an, _ = as_role(app, mk_user, 'ANALYST')
    before = snap(an)
    mk_raw(db, {'target_id': row['target_id'], 'log_type_code': row['log_type_code'], 'ip': '127.0.0.1'}, 'self ' + uid())
    after = snap(an)
    assert all(x['name'] != name for x in after['collect']['by_target'])
    assert after['collect']['total'] == before['collect']['total'] == sum(x['count'] for x in after['collect']['by_target'])


def test_limit_time_applied(app, mk_user, monkeypatch):
    import routes.dashboard as rd
    calls = []
    monkeypatch.setattr(rd, 'limit_time', lambda conn: calls.append(conn))
    an, _ = as_role(app, mk_user, 'ANALYST')
    an.get('/api/dashboard?period=24h')
    assert len(calls) == 1


# ───────── 화면 설정 ─────────

@needs_tables
def test_preferences_allowlist_partial_and_isolation(app, mk_user):
    vw, _ = as_role(app, mk_user, 'VIEWER')       # VIEWER 도 자기 설정은 바꾼다
    an, _ = as_role(app, mk_user, 'ANALYST')
    d = vw.get('/api/dashboard/preferences').json
    assert d['period'] == '24h' and d['widget_keys'] == list(dashboard.WIDGET_KEYS)
    assert all(d['widgets'][k] is True for k in dashboard.WIDGET_KEYS)
    r = vw.put('/api/dashboard/preferences', json={'widgets': {'top_ips': False}})
    assert r.status_code == 200 and r.json['widgets']['top_ips'] is False and r.json['widgets']['trend'] is True
    r = vw.put('/api/dashboard/preferences', json={'period': '7d'})
    assert r.json['period'] == '7d' and r.json['widgets']['top_ips'] is False and set(r.json) == set(d)
    r = vw.put('/api/dashboard/preferences', json={'widgets': {'top_ips': True, 'trend': False}})
    assert r.json['widgets']['top_ips'] is True and r.json['widgets']['trend'] is False and r.json['period'] == '7d'
    for bad in ({'widgets': {'nope': True}}, {'widgets': {'trend': 'yes'}}, {'widgets': ['trend']},
                {'period': '30d'}, {'theme': 'LIGHT'}, ['x']):
        assert vw.put('/api/dashboard/preferences', json=bad).status_code == 400
    assert vw.get('/api/dashboard/preferences').json['widgets']['trend'] is False   # 거절된 요청은 반영 안 됨
    other = an.get('/api/dashboard/preferences').json                                # 다른 사용자는 기본값
    assert other['period'] == '24h' and all(other['widgets'].values())
    assert vw.put('/api/dashboard/preferences', data='x', content_type='text/plain').status_code == 415


# ───────── 보안점검: 회차 제한 · 실패 시각 · 늦은 이벤트 · 캐시 · 동시 상한 · 시간 초과 · 경보 제목 ─────────

@needs_tables
def test_hours_per_tick_cap(stat, override, app):
    override('dashboard.stat_hours_per_tick', 2)
    assert aggregate(app) == 2            # 백필 3시간 중 최근 2시각
    assert aggregate(app) == 1            # 나머지는 다음 회차
    assert aggregate(app) == 0


@needs_tables
def test_failing_hour_does_not_block_others(stat, override, db, app, mk_user, monkeypatch):
    override('dashboard.stat_retry_sec', 0)
    ad, _ = as_role(app, mk_user, 'ADMIN')
    bad = now_utc().replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
    t = mk_target(db, active=False)
    put(db, t, bad + timedelta(minutes=5), severity='HIGH')
    put(db, t, bad + timedelta(hours=1, minutes=5), severity='LOW')
    live = snap(ad)
    real = dashboard._aggregate

    def flaky(conn, bucket):
        if bucket == bad:
            conn.execute('SELECT 1/0')
        real(conn, bucket)
    monkeypatch.setattr(dashboard, '_aggregate', flaky)
    assert aggregate(app) == 2            # 실패한 시각만 빠지고 나머지는 집계
    for _ in range(5):                     # 다시 시도 → stat_max_failures 번 뒤에는 더 시도하지 않음
        aggregate(app)
    row = db.execute('SELECT * FROM stat_hour_state WHERE bucket_hour = %s', (bad,)).fetchone()
    assert row['aggregated_at'] is None and row['fail_count'] == int(setting('dashboard.stat_max_failures'))
    assert 'division by zero' in row['last_error']
    assert stat_n(db, t['target_id'], bad) == 0 and stat_n(db, t['target_id'], bad + timedelta(hours=1)) == 1
    after = snap(ad)                       # 실패한 시각은 원본에서 센다 → 값이 같다
    assert norm(after) == norm(live)


@needs_tables
def test_late_event_reaggregated(stat, override, db, app, mk_user):
    override('dashboard.stat_dirty_margin_sec', 0)   # 집계 뒤에 만든 이벤트만 늦은 이벤트로 본다 (stat 과 같음, 명시)
    ad, _ = as_role(app, mk_user, 'ADMIN')
    t = mk_target(db, active=False)
    past = now_utc().replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
    assert aggregate(app) == 3
    before = snap(ad)
    at = past + timedelta(minutes=30)      # 이미 집계된 시각의 이벤트가 지금 들어옴 (옛 로그 업로드 등)
    put(db, t, at, created_ago=0, severity='HIGH')   # 만든 시각 = 지금 (늦은 이벤트)
    assert norm(snap(ad))['events'] == norm(before)['events']   # 다시 집계 전: 그 시각은 집계값
    assert stat_n(db, t['target_id'], past) == 0
    state = {r['bucket_hour']: r for r in db.execute('SELECT * FROM stat_hour_state').fetchall()}
    first_at = state[past]['aggregated_at']
    assert aggregate(app) == 1             # 늦은 이벤트를 찾아 그 시각만 다시
    again = {r['bucket_hour']: r for r in db.execute('SELECT * FROM stat_hour_state').fetchall()}
    assert again[past]['aggregated_at'] > first_at and again[past]['dirty_seen_at'] is not None
    assert all(again[h]['aggregated_at'] == state[h]['aggregated_at'] for h in state if h != past)
    assert stat_n(db, t['target_id'], past) == 1
    after = snap(ad)
    assert point(after, past) - point(before, past) == 1
    assert aggregate(app) == 0             # 같은 이벤트로 다시 되돌리지 않음


@needs_tables
def test_cache_and_concurrency_limit(override, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    override('dashboard.cache_sec', 60)
    dashboard.clear_cache()
    a = snap(an)
    assert snap(an)['generated_at'] == a['generated_at']           # 캐시
    override('dashboard.max_concurrent', 0)
    assert snap(an)['generated_at'] == a['generated_at']           # 캐시는 상한과 무관
    dashboard.clear_cache()
    r = an.get('/api/dashboard?period=24h')
    assert r.status_code == 429 and '잠시 후' in r.json['error']


def test_query_timeout_503(app, mk_user, monkeypatch):
    import psycopg

    def slow(conn, period, show):
        raise psycopg.errors.QueryCanceled('canceling statement due to statement timeout')
    monkeypatch.setattr(dashboard, '_compute', slow)
    dashboard.clear_cache()
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = an.get('/api/dashboard?period=24h')
    assert r.status_code == 503 and '시간이 초과' in r.json['error']


@needs_tables
def test_rebuild_range_limit(app):
    c = connect(app.config)
    try:
        days = int(setting('dashboard.rebuild_max_days'))
        with pytest.raises(ValueError):
            dashboard.rebuild(c, now_utc() - timedelta(days=days + 1), now_utc())
    finally:
        c.close()


@needs_tables
def test_viewer_alert_title_masked(env, db, cfg, app, mk_user):
    tgt = mk_target(db, active=False)
    mk_rule(db, method='CONDITION', event_type='ssh_login_success', severity='HIGH')
    ev(db, tgt, event_type='ssh_login_success', source_ip='198.18.250.3', user_account='acct-' + uid())
    assert detect.run_once(cfg)['created'] == 1
    ad, _ = as_role(app, mk_user, 'ADMIN')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    a = snap(ad)['recent_alerts'][0]
    v = next(x for x in snap(vw)['recent_alerts'] if x['alert_id'] == a['alert_id'])
    assert a['title'] and a['title_masked'] is False and a['rule_name']
    assert v['title'] is None and v['title_masked'] is True and v['rule_name'] == a['rule_name']


@needs_tables
def test_backfill_starts_at_oldest_data(stat, override, db, app, monkeypatch):
    """Q5 a: 백필 한도가 커도(400일) 가장 오래된 원본보다 앞 시각은 집계 · 상태 행을 만들지 않는다."""
    override('dashboard.stat_backfill_hours', 9600)
    override('dashboard.stat_hours_per_tick', 2)
    floor = now_utc().replace(minute=0, second=0, microsecond=0)
    monkeypatch.setattr(dashboard, 'data_start', lambda conn: floor - timedelta(hours=3))
    assert aggregate(app) == 2 and aggregate(app) == 1 and aggregate(app) == 0   # 회차당 2시각 상한 그대로
    rows = [r['bucket_hour'] for r in db.execute('SELECT bucket_hour FROM stat_hour_state ORDER BY 1').fetchall()]
    assert rows == [floor - timedelta(hours=h) for h in (3, 2, 1)]
    monkeypatch.setattr(dashboard, 'data_start', lambda conn: None)              # 원본이 없으면 할 일 없음
    db.execute('DELETE FROM stat_hour_state')
    assert aggregate(app) == 0

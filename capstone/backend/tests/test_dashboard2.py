"""영역 6 보강 테스트 (test_dashboard.py 의 빈 곳): 집계 = 전부 실시간 재집계 (정각 · 백필 한도 · NONE · KST 자정) ·
1h/24h 경계 · 상위 순서 · 최근 목록 · 삭제 대상 · 설정 타입 혼동 · 동시 집계 · 집계 실패 격리."""
import threading
from datetime import datetime, timedelta, timezone

import pytest

from conftest import mk_target, setting
from database.db import connect
from detectsupport import cur, env, ev, mk_rule, override, threats_of, uid  # noqa: F401
from logsupport import mk_event, mk_raw
from services import dashboard, detect
from services.common import KST, now_utc
from test_dashboard import (aggregate, as_role, attack, needs_tables, point, snap, stat, target_count)  # noqa: F401

pytestmark = needs_tables
US = timedelta(microseconds=1)
HOUR = timedelta(hours=1)


def floor_h(t=None):
    return (t or now_utc()).replace(minute=0, second=0, microsecond=0)


@pytest.fixture(autouse=True)
def _away_from_hour_boundary():
    """정각 30초 안이면 정각이 지나길 기다렸다가 시작한다. 시험 중간에 정각을 넘으면 24h · 7d 창과 '현재 시각 칸'이 밀려
    전후 비교가 어긋난다 (정각 경계 자체의 동작은 이벤트 시각으로 직접 만든 시험들이 검증한다)."""
    import time as _t
    n = now_utc()
    left = 3600 - (n.minute * 60 + n.second + n.microsecond / 1e6)
    if left < 30:
        _t.sleep(left + 1)


@pytest.fixture(autouse=True)
def _no_cache(override):
    """결과 캐시(dashboard.cache_sec)가 있어도 데이터를 바꾼 뒤 바로 다시 읽을 수 있게 끈다."""
    override('dashboard.cache_sec', 0)


@pytest.fixture
def statc(stat, db):
    """stat + 끝나면 이 테스트가 남긴 시간별 집계 행도 지운다 (siren_test 전용)."""
    yield
    db.execute("DELETE FROM stat_event_hourly WHERE bucket_hour >= now() - interval '10 days'")
    db.execute("DELETE FROM stat_raw_hourly WHERE bucket_hour >= now() - interval '10 days'")
    db.execute('DELETE FROM stat_hour_state')               # 집계 행을 지웠으니 처리 이력도 지운다 (남으면 다른 테스트가 0건으로 센다)


# 집계 처리 위치(내부 구현)에 닿는 코드는 아래 세 도우미에만 둔다. 집계 방식이 바뀌면 여기만 고친다.
def drop_cursors(db):
    """집계 이력을 없애 모든 조회가 원본 실시간이 되게 한다."""
    db.execute('DELETE FROM stat_hour_state')
    db.execute('DELETE FROM parse_cursor WHERE name = %s', (dashboard.DIRTY_CURSOR,))


def simulate_downtime(db, hours):
    """탐지기가 hours 시간 동안 멈췄던 상태 (그 이후 시각의 집계 상태가 없다)."""
    db.execute('DELETE FROM stat_hour_state WHERE bucket_hour > %s', (floor_h() - hours * HOUR,))


def hold_state_lock(cfg):
    """다른 집계 프로세스가 집계 중인 상태 (advisory lock). 연결을 닫으면 풀린다."""
    holder = connect(cfg)
    holder.execute('SELECT pg_advisory_lock(%s)', (int(setting('dashboard.stat_lock_key')),))
    return holder


def norm(d):
    """호출 시각에 따라 달라지는 값(generated_at · to · 새로고침)을 뺀 비교용."""
    return {k: d[k] for k in ('collect', 'events', 'trend', 'trend_daily', 'attack_types')}


def mk_ev(db, t, at, severity=None, etype='ssh_auth_failed', raw=True):
    r = mk_raw(db, t, 'x ' + uid(), received_at=at)
    e = mk_event(db, t, r, event_type=etype, event_time=at, severity=severity)
    # 만든 지 오래된 이벤트로 (집계 직전에 들어온 이벤트는 '늦은 이벤트' 판정으로 한 번 더 집계될 수 있다)
    db.execute("UPDATE normalized_event SET created_at = now() - interval '1 hour' WHERE event_id = %s", (e['event_id'],))


def stat_rows(db, tid):
    return {r['bucket_hour']: r['n'] for r in db.execute(
        'SELECT bucket_hour, sum(event_count)::int AS n FROM stat_event_hourly WHERE target_id = %s GROUP BY 1',
        (tid,)).fetchall()}


# ───────── 집계 = 전부 실시간 (정각 · 백필 한도 · NONE) ─────────

def test_stat_plus_live_equals_all_live_at_hour_and_backfill_boundaries(statc, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    h = floor_h() - 3 * HOUR                                  # = 백필 한도 시작 (백필 3시간)
    sev = [None, 'HIGH', None, 'LOW', 'HIGH', None, 'MEDIUM', None]
    times = [h - US, h, h + HOUR - US, h + HOUR, h + 2 * HOUR - US, h + 2 * HOUR, h + 3 * HOUR - US, h + 3 * HOUR]
    before = snap(an)
    for at, s in zip(times, sev):
        mk_ev(db, t, at, s)
    drop_cursors(db)
    live = snap(an)                                           # 처리 위치 없음 = 전부 원본
    assert aggregate(app) == 3
    agg = snap(an)
    assert norm(agg) == norm(live)
    # 시간 칸: 정각 이벤트는 그 시각 칸, 직전 1µs 는 앞 칸
    exp = {h - HOUR: 1, h: 2, h + HOUR: 2, h + 2 * HOUR: 2, h + 3 * HOUR: 1}
    for hh, n in exp.items():
        assert point(agg, hh) - point(before, hh) == n, hh
    # 집계 표: 끝난 3시간만 (한도 밖 · 현재 시각은 행 없음), NONE 은 따로 센다
    assert stat_rows(db, t['target_id']) == {h: 2, h + HOUR: 2, h + 2 * HOUR: 2}
    none_rows = db.execute("SELECT sum(event_count)::int AS n FROM stat_event_hourly WHERE target_id = %s "
                           "AND severity = 'NONE'", (t['target_id'],)).fetchone()['n']
    assert none_rows == 2
    raws = db.execute('SELECT bucket_hour, raw_log_count FROM stat_raw_hourly WHERE target_id = %s', (t['target_id'],)).fetchall()
    assert {r['bucket_hour']: r['raw_log_count'] for r in raws} == {h: 2, h + HOUR: 2, h + 2 * HOUR: 2}
    # 등급 없음은 전체에만, 등급 합 = 전체 - NONE
    d_total = agg['events']['total'] - before['events']['total']
    d_sev = sum(agg['events']['by_severity'].values()) - sum(before['events']['by_severity'].values())
    assert d_total == 8 and d_sev == 8 - 4


def test_backfill_limit_gap_is_counted_live(statc, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    oldest = floor_h() - 3 * HOUR
    for at in (oldest - HOUR, oldest - US, oldest, oldest + HOUR + US):
        mk_ev(db, t, at, 'LOW')
    drop_cursors(db)
    live = snap(an)
    simulate_downtime(db, 10)                                 # 탐지기가 오래 멈췄다 (백필 한도보다 앞)
    assert aggregate(app) == 3
    assert set(stat_rows(db, t['target_id'])) == {oldest, oldest + HOUR}
    assert norm(snap(an)) == norm(live)
    # 건너뛴 구간의 옛 집계 행이 남아 있어도 (집계 시작 전) 쓰지 않는다
    db.execute("INSERT INTO stat_event_hourly VALUES (%s, %s, 'ssh_auth_failed', 'LOW', 999)", (oldest - HOUR, t['target_id']))
    assert norm(snap(an)) == norm(live)


def test_rebuild_picks_up_late_event(statc, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    h = floor_h() - 2 * HOUR
    mk_ev(db, t, h + 5 * timedelta(minutes=1), 'LOW')
    assert aggregate(app) == 3
    mk_ev(db, t, h + timedelta(minutes=30), 'HIGH')            # 집계 뒤 늦게 들어온 과거 이벤트
    c = connect(app.config)
    try:
        assert dashboard.rebuild(c, h, h + HOUR) == 1
    finally:
        c.close()
    assert stat_rows(db, t['target_id']) == {h: 2}
    drop_cursors(db)
    live = snap(an)
    assert aggregate(app) == 3
    assert norm(snap(an)) == norm(live)


# ───────── 1h · 24h 가장자리 · KST 자정 ─────────

def test_1h_bucket_edges(db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    for _ in range(6):
        n = now_utc()
        five = n.replace(minute=n.minute - n.minute % 5, second=0, microsecond=0)
        start = five - timedelta(minutes=55)
        before = snap(an, '1h')
        for at in (start - US, start, five - US, five, n + timedelta(minutes=10)):
            mk_ev(db, t, at, 'LOW')
        after = snap(an, '1h')
        if not (before['from'] == after['from'] and after['trend']['points'][0]['t'] == start.astimezone(KST).isoformat()):
            continue                                            # 검사 중 5분 경계를 넘음 → 다시
        pts = after['trend']['points']
        assert len(pts) == 12 and pts[-1]['t'] == five.astimezone(KST).isoformat()
        delta = lambda i: pts[i]['count'] - before['trend']['points'][i]['count']   # noqa: E731
        assert delta(0) == 1                                    # 첫 칸 시작 정각 포함
        assert delta(-2) == 1 and delta(-1) == 1                # five-1µs 는 앞 칸, five 는 마지막 칸
        assert after['events']['total'] - before['events']['total'] == 3   # 시작 직전 · 미래는 제외
        return
    pytest.fail('5분 경계에 계속 걸려 검사하지 못함')


def test_24h_edges_and_future(statc, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    for _ in range(4):
        fh = floor_h()
        start = fh - 23 * HOUR
        before = snap(an)
        for at in (start - US, start, fh, now_utc() + timedelta(hours=1)):
            mk_ev(db, t, at, 'LOW')
        drop_cursors(db)
        live = snap(an)
        assert aggregate(app) == 3
        agg = snap(an)
        if floor_h() != fh or before['from'] != live['from'] or live['from'] != agg['from']:
            continue
        assert norm(agg) == norm(live)
        assert len(agg['trend']['points']) == 24 and agg['trend']['points'][0]['t'] == start.astimezone(KST).isoformat()
        assert agg['events']['total'] - before['events']['total'] == 2          # start · fh
        assert point(agg, start) - point(before, start) == 1 and point(agg, fh) - point(before, fh) == 1
        return
    pytest.fail('정각 경계에 계속 걸림')


def test_daily_sum_matches_hourly_across_kst_midnight(statc, db, app, mk_user, override):
    override('dashboard.stat_backfill_hours', 168)            # 7일 전체를 집계로
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    kd = datetime.now(KST).date() - timedelta(days=3)
    m = datetime(kd.year, kd.month, kd.day, tzinfo=KST)        # KST 자정
    before = snap(an, '7d')
    mk_ev(db, t, m - US, 'LOW')
    mk_ev(db, t, m, 'LOW')
    mk_ev(db, t, m + HOUR - US, 'LOW')
    drop_cursors(db)
    live = snap(an, '7d')
    assert aggregate(app) >= 160
    agg = snap(an, '7d')
    if before['from'] != agg['from']:
        pytest.skip('정각 경계를 넘음')
    assert norm(agg) == norm(live)
    day = lambda d, x: next(p['count'] for p in d['trend_daily'] if p['t'] == f'{x}T00:00:00+09:00')   # noqa: E731
    prev = kd - timedelta(days=1)
    assert day(agg, prev) - day(before, prev) == 1 and day(agg, kd) - day(before, kd) == 2
    assert sum(x['count'] for x in agg['trend_daily']) == sum(p['count'] for p in agg['trend']['points'])
    assert point(agg, m - HOUR) - point(before, m - HOUR) == 1 and point(agg, m) - point(before, m) == 2


# ───────── 상위 · 최근 · 삭제 대상 ─────────

def mk_threat(db, rid, ip, ago=0, severity='LOW', user=None, detected=None):
    return db.execute(
        """
        INSERT INTO threat_event (threat_no, rule_id, rule_version, detected_at, first_event_time, last_event_time, group_key,
                                  source_ip, user_account, log_type_code, severity, original_severity, evidence)
        VALUES (%s, %s, 1, %s, now(), now(), 'k', %s::inet, %s, 'AUTH', %s, %s, '{}'::jsonb) RETURNING threat_id
        """, ('T-' + uid() * 2, rid, detected or (now_utc() - timedelta(seconds=ago)), ip, user, severity, severity)).fetchone()['threat_id']


def test_top_ips_order_tie_limit_and_period(cur, db, override, app, mk_user):
    override('dashboard.top_limit', 3)
    an, _ = as_role(app, mk_user, 'ANALYST')
    rid = mk_rule(db, method='CONDITION')
    a, b9, b10, c = '198.18.200.200', '198.18.200.9', '198.18.200.10', '198.18.200.50'
    for ip, n in ((a, 40), (b10, 30), (b9, 30), (c, 20)):
        for _ in range(n):
            mk_threat(db, rid, ip)
    for _ in range(60):
        mk_threat(db, rid, None)                                # IP 없는 위협은 상위에서 제외
    for _ in range(100):
        mk_threat(db, rid, '198.18.200.99', detected=now_utc() - timedelta(days=2))   # 24h 밖
    d = snap(an)
    mine = [x for x in d['top_ips'] if x['source_ip'].startswith('198.18.200.')]
    got = [(x['source_ip'], x['count']) for x in d['top_ips'][:3]]
    assert got[0] == (a, 40) and sorted(got[1:]) == sorted([(b9, 30), (b10, 30)])   # 동률은 둘 다 들어감 (순서는 아래 별도 테스트)
    assert len(d['top_ips']) == 3 and len(mine) == 3
    seven = snap(an, '7d')
    assert seven['top_ips'][0] == {'source_ip': '198.18.200.99', 'count': 100}
    h1 = snap(an, '1h')
    assert (h1['top_ips'][0]['source_ip'], h1['top_ips'][0]['count']) == (a, 40)


def test_top_ips_tie_numeric_order(cur, db, override, app, mk_user):
    override('dashboard.top_limit', 200)
    an, _ = as_role(app, mk_user, 'ANALYST')
    rid = mk_rule(db, method='CONDITION')
    for ip in ('198.18.203.10', '198.18.203.9'):
        for _ in range(45):
            mk_threat(db, rid, ip)
    mine = [x['source_ip'] for x in snap(an)['top_ips'] if x['source_ip'].startswith('198.18.203.')]
    assert mine == ['198.18.203.9', '198.18.203.10']


def test_attack_types_order_tie_limit_and_null_excluded(statc, db, override, app, mk_user):
    override('dashboard.top_limit', 200)
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    types = db.execute('SELECT DISTINCT ON (attack_type) attack_type, event_type_code FROM event_type '
                       'WHERE attack_type IS NOT NULL ORDER BY attack_type, event_type_code').fetchall()
    assert len(types) >= 3
    null_et = db.execute('SELECT event_type_code FROM event_type WHERE attack_type IS NULL LIMIT 1').fetchone()['event_type_code']
    before = snap(an)
    cnt = {x['attack_type']: x['count'] for x in before['attack_types']}
    pick = types[:3]
    top = max(cnt.get(p['attack_type'], 0) for p in pick) + 2
    add = {p['attack_type']: top - cnt.get(p['attack_type'], 0) for p in pick[:2]}      # 앞 둘은 같은 건수로 만든다
    add[pick[2]['attack_type']] = 1
    now = now_utc() - timedelta(minutes=1)
    for p in pick:
        for _ in range(add[p['attack_type']]):
            mk_ev(db, t, now, 'LOW', etype=p['event_type_code'])
    for _ in range(5):
        mk_ev(db, t, now, 'LOW', etype=null_et)               # attack_type NULL 은 통계 제외
    drop_cursors(db)
    live = snap(an)
    assert aggregate(app) == 3
    agg = snap(an)
    assert norm(agg) == norm(live)
    got = [(x['attack_type'], x['count']) for x in agg['attack_types']]
    assert got == sorted(got, key=lambda x: (-x[1], x[0]))      # 건수 내림차순, 동률은 이름 순
    final = {**cnt, **{k: cnt.get(k, 0) + v for k, v in add.items()}}
    assert dict(got) == final
    t0, t1 = pick[0]['attack_type'], pick[1]['attack_type']
    assert dict(got)[t0] == dict(got)[t1] == top                # 동률을 실제로 만들었다
    override('dashboard.top_limit', 2)
    assert [(x['attack_type'], x['count']) for x in snap(an)['attack_types']] == got[:2]


def mk_alert(db, rid, ago, status='NEW', severity='LOW'):
    tid = mk_threat(db, rid, '198.18.202.1', detected=now_utc() - ago)
    return db.execute("INSERT INTO alert (alert_no, threat_id, severity, title, status, created_at) "
                      "VALUES (%s, %s, %s, 't', %s, now() - %s) RETURNING alert_id",
                      ('ALT-T' + uid(), tid, severity, status, ago)).fetchone()['alert_id']


def test_recent_lists_order_limit_and_new_count(cur, db, override, app, mk_user):
    override('dashboard.recent_limit', 3)
    an, _ = as_role(app, mk_user, 'ANALYST')
    rid = mk_rule(db, method='CONDITION')
    before = snap(an)
    same = now_utc() - timedelta(seconds=2)
    ids = [mk_threat(db, rid, '198.18.201.1', detected=now_utc() - timedelta(seconds=s)) for s in (30, 20, 10)]
    tie1, tie2 = mk_threat(db, rid, '198.18.201.2', detected=same), mk_threat(db, rid, '198.18.201.3', detected=same)
    old = mk_threat(db, rid, '198.18.201.4', detected=now_utc() - timedelta(days=3))
    d = snap(an)
    assert [x['threat_id'] for x in d['recent_threats']] == [tie2, tie1, ids[2]]        # 시각 내림차순, 같으면 id 큰 순
    assert len(snap(an, '7d')['recent_threats']) == 3 and old not in [x['threat_id'] for x in d['recent_threats']]
    # 경보: 기간 안 최신 순 · 개수 제한 · new_count 는 기간과 무관하게 NEW 전부
    a = [mk_alert(db, rid, timedelta(minutes=m)) for m in (5, 4, 3, 2)]
    a_old = mk_alert(db, rid, timedelta(days=30))
    a_ack = mk_alert(db, rid, timedelta(minutes=1), status='ACK')
    d = snap(an)
    assert [x['alert_id'] for x in d['recent_alerts']] == [a_ack, a[3], a[2]]
    assert d['alerts']['new_count'] - before['alerts']['new_count'] == 5               # 4 + 오래된 1 (ACK 제외)
    assert a_old not in [x['alert_id'] for x in snap(an, '7d')['recent_alerts']]


def test_deleted_target_excluded(statc, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t, gone = mk_target(db, active=False), mk_target(db, active=False)
    at = now_utc() - timedelta(minutes=1)
    for x in (t, gone):
        for _ in range(2):
            mk_raw(db, x, 'r ' + uid(), received_at=at)
    drop_cursors(db)
    before = snap(an)
    assert target_count(before, gone['target_id']) == 2
    h = floor_h() - HOUR
    mk_raw(db, gone, 'r ' + uid(), received_at=h + timedelta(minutes=1))                # 집계되는 시각에도
    assert aggregate(app) == 3
    db.execute('UPDATE collect_target SET deleted_at = now() WHERE target_id = %s', (gone['target_id'],))
    after = snap(an)
    assert target_count(after, gone['target_id']) is None and target_count(after, t['target_id']) == 2
    assert after['collect']['total'] == sum(x['count'] for x in after['collect']['by_target'])
    assert after['collect']['total'] <= before['collect']['total'] - 2


# ───────── 화면 설정: 타입 혼동 · 격리 ─────────

@pytest.mark.parametrize('bad', [
    {'period': ['24h']}, {'period': {'a': 1}}, {'period': 5}, {'period': ''}, {'period': '24H'}, {'period': True},
    {'widgets': None}, {'widgets': 'trend'}, {'widgets': 1}, {'widgets': [True]},
    {'widgets': {'trend': None}}, {'widgets': {'trend': 1}}, {'widgets': {'trend': 0}}, {'widgets': {'trend': 'false'}},
    {'widgets': {'trend': {'x': 1}}}, {'widgets': {'trend': [True]}}, {'widgets': {'': True}},
    {'widgets': {'trend': True, 'bogus': True}}, {'period': '7d', 'theme': 'LIGHT'}, {'extra': 1},
])
def test_preferences_type_confusion_400(app, mk_user, bad):
    c, _ = as_role(app, mk_user, 'ANALYST')
    base = c.get('/api/dashboard/preferences').json
    r = c.put('/api/dashboard/preferences', json=bad)
    assert r.status_code == 400, (bad, r.status_code)
    assert c.get('/api/dashboard/preferences').json == base                    # 일부만 반영되지 않는다


def test_preferences_non_object_bodies_and_huge(app, mk_user):
    c, _ = as_role(app, mk_user, 'ANALYST')
    for body in ('null', '[]', '"x"', '1', 'true', '{', ''):
        assert c.put('/api/dashboard/preferences', data=body, content_type='application/json').status_code == 400, body
    big = {'widgets': {f'k{i}': True for i in range(50000)}}
    assert c.put('/api/dashboard/preferences', json=big).status_code in (400, 413)
    assert c.put('/api/dashboard/preferences', json={'period': 'x' * 1_000_000}).status_code in (400, 413)
    deep = {'widgets': {'trend': {'a': {'a': {'a': {}}}}}}
    assert c.put('/api/dashboard/preferences', json=deep).status_code == 400
    r = c.put('/api/dashboard/preferences', json={'period': None, 'widgets': {}})   # 아무것도 안 바꾸는 요청은 허용
    assert r.status_code == 200 and r.json['period'] == '24h'


def test_preferences_isolation_persistence_and_stored_garbage(app, mk_user, db):
    a, ua = as_role(app, mk_user, 'ADMIN')
    b, ub = as_role(app, mk_user, 'ANALYST')
    assert a.put('/api/dashboard/preferences', json={'period': '1h', 'widgets': {'collect': False}}).status_code == 200
    assert b.put('/api/dashboard/preferences', json={'widgets': {'top_ips': False}}).status_code == 200
    pa, pb = a.get('/api/dashboard/preferences').json, b.get('/api/dashboard/preferences').json
    assert pa['period'] == '1h' and pa['widgets']['collect'] is False and pa['widgets']['top_ips'] is True
    assert pb['period'] == '24h' and pb['widgets']['collect'] is True and pb['widgets']['top_ips'] is False
    from conftest import do_login
    a2 = app.test_client()                                      # 다시 로그인해도 유지
    assert do_login(a2, ua).status_code == 200 and a2.get('/api/dashboard/preferences').json == pa
    # DB 에 직접 들어간 이상한 값도 500 없이 안전한 값으로
    db.execute("UPDATE user_preference SET dashboard_widgets = %s::jsonb WHERE user_id = %s",
               ('{"trend": "no", "bogus": 1, "top_ips": false}', ub['user_id']))
    r = b.get('/api/dashboard/preferences')
    assert r.status_code == 200 and r.json['widgets']['top_ips'] is False and 'bogus' not in r.json['widgets']
    db.execute("UPDATE user_preference SET dashboard_widgets = '[1,2]'::jsonb WHERE user_id = %s", (ub['user_id'],))
    assert all(b.get('/api/dashboard/preferences').json['widgets'].values())
    assert b.put('/api/dashboard/preferences', json={'widgets': {'trend': False}}).status_code == 200


@pytest.mark.parametrize('q', ['period=24H', 'period=1d', 'period=bogus'])
def test_dashboard_period_variants_400(app, mk_user, q):
    c, _ = as_role(app, mk_user, 'VIEWER')
    assert c.get('/api/dashboard?' + q).status_code == 400
    assert c.get('/api/dashboard?period=').status_code == 200 and c.get('/api/dashboard').json['period'] == '24h'


# ───────── 동시 집계 · 실패 격리 ─────────

def hour_sum(db):
    s = floor_h() - 3 * HOUR
    return (db.execute('SELECT coalesce(sum(event_count), 0)::int AS n FROM stat_event_hourly WHERE bucket_hour >= %s '
                       'AND bucket_hour < %s', (s, floor_h())).fetchone()['n'],
            db.execute('SELECT count(*)::int AS n FROM normalized_event WHERE event_time >= %s AND event_time < %s',
                       (s, floor_h())).fetchone()['n'])


def test_concurrent_aggregate_no_double_rows(statc, db, cfg):
    t = mk_target(db, active=False)
    h = floor_h() - 3 * HOUR
    for i in range(6):
        mk_ev(db, t, h + i * HOUR / 2 + timedelta(seconds=7), 'LOW')
    for _ in range(3):
        drop_cursors(db)
        db.execute("DELETE FROM stat_event_hourly WHERE bucket_hour >= %s", (h,))
        db.execute("DELETE FROM stat_raw_hourly WHERE bucket_hour >= %s", (h,))
        bar, out = threading.Barrier(3), [None] * 3

        def work(i):
            bar.wait()
            out[i] = dashboard.aggregate_safe(cfg)
        ts = [threading.Thread(target=work, args=(i,)) for i in range(3)]
        [x.start() for x in ts]
        [x.join(60) for x in ts]
        assert None not in out                                  # 실패(예외) 없음
        assert sum(out) == 3                                    # 각 시간은 한 번만 집계됨
        stat_n, live_n = hour_sum(db)
        assert stat_n == live_n
        assert db.execute('SELECT count(*) - count(DISTINCT (bucket_hour, target_id, event_type_code, severity)) AS d '
                          'FROM stat_event_hourly').fetchone()['d'] == 0


def test_skip_locked_when_cursor_held(statc, db, app, cfg):
    simulate_downtime(db, 4)
    holder = hold_state_lock(cfg)
    try:
        assert aggregate(app) == 0                              # 기다리지 않고 건너뜀
        assert dashboard.aggregate_safe(cfg) == 0
    finally:
        holder.rollback()
        holder.close()
    assert aggregate(app) == 3


def test_stop_event_prevents_aggregation(statc, db, app):
    stop = threading.Event()
    stop.set()
    c = connect(app.config)
    try:
        assert dashboard.aggregate_pending(c, stop) == 0
    finally:
        c.close()
    assert db.execute('SELECT count(*) AS n FROM stat_event_hourly WHERE bucket_hour >= %s', (floor_h() - 3 * HOUR,)).fetchone()['n'] == 0


def clear_retry(db):
    """실패한 시각의 재시도 대기 시간을 없앤다 (재시도 간격을 기다리지 않으려고)."""
    db.execute('UPDATE stat_hour_state SET next_try_at = NULL')


def test_midway_failure_isolated_counted_live_and_retried(statc, db, app, cfg, mk_user, monkeypatch):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    h = floor_h() - 3 * HOUR
    for i in range(3):
        mk_ev(db, t, h + i * HOUR + timedelta(minutes=3), 'LOW')
    drop_cursors(db)
    live = snap(an)
    real, calls = dashboard._aggregate, []

    def flaky(conn, bucket):
        calls.append(bucket)
        if len(calls) == 2:
            conn.execute('SELECT 1/0')                          # 두 번째로 시도한 시각에서 DB 오류 (트랜잭션 중단)
        return real(conn, bucket)
    monkeypatch.setattr(dashboard, '_aggregate', flaky)
    assert dashboard.aggregate_safe(cfg) == 2                   # 예외 없이 · 실패한 시각만 빼고 나머지는 집계
    assert len(calls) == 3 and len(stat_rows(db, t['target_id'])) == 2
    failed = (set(calls) - set(stat_rows(db, t['target_id']))).pop()
    assert norm(snap(an)) == norm(live)                         # 실패한 시각은 원본에서 센다
    dashboard.aggregate_safe(cfg)                               # 재시도 간격 안에서는 그 시각을 다시 시도하지 않음
    assert failed not in stat_rows(db, t['target_id'])
    monkeypatch.setattr(dashboard, '_aggregate', real)
    clear_retry(db)
    assert dashboard.aggregate_safe(cfg) >= 1                   # 간격이 지나면 다시 (다른 이벤트의 늦은 재집계가 섞일 수 있음)
    assert set(stat_rows(db, t['target_id'])) == {h, h + HOUR, h + 2 * HOUR} and failed in stat_rows(db, t['target_id'])
    assert norm(snap(an)) == norm(live)


def test_tick_survives_aggregate_and_detect_failures(env, db, cfg, monkeypatch):
    import detector.__main__ as dm
    tgt = mk_target(db, active=False)
    rid = mk_rule(db, method='CONDITION', severity='LOW')
    ev(db, tgt, source_ip='198.18.250.9')
    engine = detect.DetectionEngine(cfg, cfg['DETECTION_BATCH_SIZE'])
    seen = []

    def bad_agg(conn, stop=None):
        seen.append(1)
        raise RuntimeError('boom')
    monkeypatch.setattr(dashboard, 'aggregate_pending', bad_agg)
    status = dm.Status()
    dm.tick(engine, cfg, status, None)                          # 집계 실패 → 탐지 결과는 그대로
    assert seen and status.get()[0] == 'UP' and len(threats_of(db, rid)) == 1
    # 반대: 탐지가 예외를 내도 집계는 시도하고 tick 은 예외를 내지 않는다
    monkeypatch.setattr(engine, 'run_all', lambda: (_ for _ in ()).throw(RuntimeError('detect down')))
    seen.clear()
    dm.tick(engine, cfg, status, None)
    assert status.get()[0] == 'DEGRADED' and seen

"""영역 8 보강 테스트 (test_settings.py 의 빈 곳): 모든 설정 키의 최소 · 최대 · 소비자 · 타입 혼동 · 교차 검증 ·
캐시 · 경보 정책 THRESHOLD 효과 · 화면 설정 경합 · 보관 기간 정리(월 경계 · DEFAULT 파티션 · 연결된 위협 · 잠금) ·
감사 가림 · 이력 · 상태."""
import json
import os
import threading
import time as _time
from datetime import datetime, timedelta, timezone

import pytest

import run
from config import Config
from conftest import do_login, mk_target, setting
from database.db import connect, jsonb
from detectsupport import alert_of, cur, env, ev, mk_rule, override, threats_of, uid  # noqa: F401
from logsupport import mk_event, mk_raw, window
from services import detect, retention, settings, sysconfig
from services.common import KST, now_utc
from test_settings import (NEXT_MONTH, OLD_MONTH, OLD_NAMES, as_role, keep, old_partitions, protected_counts, purge_now,  # noqa: F401
                           put, today)
from test_settings import pytestmark  # noqa: F401  (13_settings.sql 적용 여부)

UTC = timezone.utc

_c = connect(run.app.config)
INT_KEYS = [(r['k'], int(r['lo']), int(r['hi'])) for r in _c.execute(
    "SELECT setting_key AS k, min_value AS lo, max_value AS hi FROM system_setting "
    "WHERE editable AND value_type = 'int' AND min_value IS NOT NULL AND max_value IS NOT NULL ORDER BY 1").fetchall()]
_c.close()


def second_session(app, user):
    c = app.test_client()
    assert do_login(c, user).status_code == 200
    return c


# ───────── 메타데이터 ─────────

def test_metadata_integrity(db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    items = ad.get('/api/settings').json['content']
    assert len(items) >= 83 and len({x['key'] for x in items}) == len(items)
    for x in items:
        assert x['category'] and x['description'] and x['value_type'] in ('int', 'string', 'time', 'bool', 'enum', 'json'), x['key']
        if x['editable'] and x['value_type'] == 'int':
            assert x['min_value'] is not None and x['max_value'] is not None and x['min_value'] <= x['max_value'], x['key']
            assert x['min_value'] >= 0, x['key']                                   # 음수 하한 없음
        if x['value_type'] == 'enum':
            assert x['enum_values'], x['key']
        assert x['category'] == x['key'].split('.')[0], x['key']                   # 카테고리 = 키 접두어
    ro = {x['key'] for x in items if not x['editable']}
    assert {'collect.heartbeat_sec', 'detect.heartbeat_sec', 'parse.heartbeat_sec', 'detect.startup_lookback_min'} <= ro
    assert all(k.endswith(('_lock_key', 'heartbeat_sec', 'font_path', 'font_index', 'self_target_name', 'default_timezone',
                           'startup_lookback_min')) for k in ro), sorted(ro)


def test_stored_values_satisfy_their_metadata(db):
    """저장된 값이 자기 메타데이터(형식 · 범위)를 만족한다. 시험이 바꿔 두고 안 되돌린 값이 있으면 여기서 드러난다."""
    bad = []
    for r in db.execute("SELECT setting_key k, setting_value v, value_type t, min_value lo, max_value hi "
                        "FROM system_setting WHERE value_type IS NOT NULL AND editable").fetchall():
        v = r['v']
        if r['t'] == 'int':
            if not isinstance(v, int) or isinstance(v, bool) or (r['lo'] is not None and v < r['lo']) \
                    or (r['hi'] is not None and v > r['hi']):
                bad.append((r['k'], v, r['lo'], r['hi']))
        elif r['t'] == 'time' and not sysconfig._TIME.fullmatch(str(v)):
            bad.append((r['k'], v))
    assert bad == []


LIMITS = {k: (lo, hi) for k, lo, hi in INT_KEYS}
PAIRS = [tuple(x) + (False,) * (4 - len(x)) for x in sysconfig._PAIRS]   # (작은 쪽, 큰 쪽, 배수, 엄격)
DELAYED = tuple(sysconfig.DELAYED_DECREASE)                              # 줄이면 예약(202)하는 키


def prepare_partner(db, key):
    """짝이 있는 키는 짝을 가장 넉넉한 값으로 (작은 쪽의 짝은 큰 쪽 최대, 큰 쪽의 짝은 작은 쪽 최소) 직접 맞춰 둔다."""
    for small, big, _, _s in PAIRS:
        if key == small and big in LIMITS:
            db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(LIMITS[big][1]), big))
        if key == big and small in LIMITS:
            db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(LIMITS[small][0]), small))
    settings.clear_cache()


@pytest.mark.parametrize('key,lo,hi', INT_KEYS, ids=[k for k, _, _ in INT_KEYS])
def test_every_int_key_accepts_limits_and_rejects_outside(keep, db, app, mk_user, key, lo, hi):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    prepare_partner(db, key)
    for v in (hi, lo):                                              # 늘리는 쪽 먼저 (줄이기는 예약 키가 있어 마지막)
        r = put(ad, key, v)
        if key in DELAYED and v == lo and setting(key) > lo:
            assert r.status_code == 202 and r.json['pending']['new_value'] == lo, (key, r.json)   # 줄이기는 예약 (값은 그대로)
            assert setting(key) == hi
            continue
        assert r.status_code == 200, (key, v, r.json)
        assert setting(key) == v
    for v in (lo - 1, hi + 1):
        assert put(ad, key, v).status_code == 400, (key, v)


@pytest.mark.parametrize('which', ['lo', 'hi'])
def test_all_int_settings_at_limits_do_not_break_consumers(keep, env, db, app, mk_user, cfg, which):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    an, _ = as_role(app, mk_user, 'ANALYST')
    tgt = mk_target(db, active=False)
    rid = mk_rule(db, method='CONDITION', severity='LOW')
    ev(db, tgt, source_ip='198.18.252.1')
    for k, lo, hi in INT_KEYS:
        db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(lo if which == 'lo' else hi), k))
    settings.clear_cache()
    w, d = window(), today()
    urls = ['/api/dashboard?period=24h', '/api/dashboard?period=1h', '/api/dashboard?period=7d', '/api/system/status',
            '/api/system/storage', f'/api/system/audit-log?from={d}&to={d}', f'/api/system/login-history?from={d}&to={d}',
            '/api/settings', '/api/settings/alert-policy', '/api/alerts', '/api/threats', '/api/rules',
            f"/api/analysis/threats?from={d}&to={d}", f"/api/logs/events?from={w['from']}&to={w['to']}",
            f"/api/logs/raw?from={w['from']}&to={w['to']}", '/api/reports/preview?period_type=DAILY&items=EVENT_STATS,TOP_IPS',
            '/api/reports/preview?period_type=WEEKLY&items=TARGET_LOG_STATS,ATTACK_TYPES,SEVERITY_THREATS']
    for u in urls:
        r = ad.get(u)
        assert r.status_code < 500 or r.status_code == 503, (which, u, r.status_code, r.data[:200])
    r = an.post('/api/reports', json={'period_type': 'DAILY', 'items': ['SEVERITY_THREATS'], 'format': 'CSV'})
    assert r.status_code < 500 or r.status_code == 503, (which, r.status_code)
    out = detect.run_once(cfg)                                                      # 탐지 엔진도 한계 값으로 동작
    assert out['skipped'] is False and out['processed'] >= 0
    c = connect(cfg)
    try:
        retention.run(c, dry_run=True)                                              # 정리(미리 보기)도
    finally:
        c.close()


# ───────── PUT 값 타입 혼동 · 키 ─────────

@pytest.mark.parametrize('value', [None, '', ' ', 'x', '90', 1.5, 90.0, True, False, [], [90], {}, {'a': 1}, -1, 0, 6, 3651,
                                   10 ** 30, 1e30, -10 ** 30])
def test_int_key_type_confusion(keep, app, mk_user, value):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    before = setting('log.retention_days')
    assert put(ad, 'log.retention_days', value).status_code == 400, repr(value)
    assert setting('log.retention_days') == before


@pytest.mark.parametrize('value', [None, '', 3, True, [], {}, '3:00', '24:00', '03:60', '03:00:00', '3', '0300', ' 03:00',
                                   '03:00\n', '03：00', 'ab:cd', '99:99', '-1:00'])
def test_time_key_type_confusion(keep, app, mk_user, value):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    before = setting('log.purge_time')
    assert put(ad, 'log.purge_time', value).status_code == 400, repr(value)
    assert setting('log.purge_time') == before


def test_time_key_rejects_fullwidth_digits(keep, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    assert put(ad, 'log.purge_time', '０３:００').status_code == 400


def test_put_body_and_key_shapes(app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    for body in ('null', '[]', '1', '"x"', '{', ''):
        assert ad.put('/api/settings/log.retention_days', data=body, content_type='application/json').status_code == 400, body
    assert ad.put('/api/settings/log.retention_days', json={'val': 90}).status_code == 400
    for key in ('..%2f..%2fetc', 'x' * 5000, "log.retention_days' OR '1'='1", '%'):
        assert ad.put(f'/api/settings/{key}', json={'value': 90}).status_code in (400, 404, 405), key[:30]
    assert ad.put('/api/settings/', json={'value': 90}).status_code in (404, 405)


def test_put_key_with_nul_is_404(app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    assert ad.put('/api/settings/log.retention_days%00', json={'value': 90}).status_code in (400, 404)
    assert ad.delete('/api/settings/log.retention_days%00/pending').status_code in (400, 404)


def test_read_only_keys_reject_any_value(db, keep, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    ro = [r['setting_key'] for r in db.execute('SELECT setting_key FROM system_setting WHERE NOT editable').fetchall()]
    assert len(ro) >= 8
    for k in ro:
        before = setting(k)
        for v in (before, 1, 'x', None):
            assert put(ad, k, v).status_code == 400, (k, v)
        assert setting(k) == before


def test_put_unchanged_value_writes_no_audit(keep, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    cur_v = setting('ui.notice_redirect_ms')
    n = db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE target_id = 'ui.notice_redirect_ms'").fetchone()['n']
    assert put(ad, 'ui.notice_redirect_ms', cur_v).status_code == 200
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE target_id = 'ui.notice_redirect_ms'").fetchone()['n'] == n
    assert put(ad, 'ui.notice_redirect_ms', cur_v + 1).status_code == 200
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE target_id = 'ui.notice_redirect_ms'").fetchone()['n'] == n + 1


def test_stored_float_in_int_key_is_consistent(db, keep, app, mk_user):
    v = setting('parse.self_watch_lag_sec')
    assert isinstance(v, int) and not isinstance(v, bool)


# ───────── 교차 검증 ─────────

@pytest.mark.parametrize('small,big,factor,strict', PAIRS, ids=[f'{a}<{"" if st else "="}{b}x{f}' for a, b, f, st in PAIRS])
def test_pair_constraints_enforced(keep, db, app, mk_user, small, big, factor, strict):
    if small not in LIMITS or big not in LIMITS:
        pytest.skip('읽기 전용 키가 낀 짝 (값은 시드로 고정)')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    (slo, shi), (blo, bhi) = LIMITS[small], LIMITS[big]
    db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(slo), small))
    db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(blo), big))
    settings.clear_cache()
    limit = blo * factor - (1 if strict else 0)                    # 큰 쪽이 최소일 때 작은 쪽이 가질 수 있는 최댓값
    if limit < shi:
        assert put(ad, small, limit + 1).status_code == 400, '작은 쪽이 큰 쪽 × 배수를 넘으면 거절'
        assert put(ad, small, limit).status_code in (200, 202)
        top = min(shi, bhi * factor - (1 if strict else 0))
        if top > limit and big not in DELAYED:                     # 큰 쪽을 줄여 작은 쪽보다 낮추는 것도 거절
            db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(bhi), big))
            db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(top), small))
            settings.clear_cache()
            assert put(ad, big, blo).status_code == 400
    else:
        assert put(ad, small, shi).status_code == 200              # 범위상 어긋날 수 없는 짝 (예: 비밀번호 최소 ≤ 64 ≤ 최대)
        assert put(ad, big, blo).status_code in (200, 202)


@pytest.mark.parametrize('first,second,why', [
    pytest.param(('auth.session_idle_min', 5), ('ui.session_refresh_sec', 3600), '세션 갱신 주기(1시간)가 유휴 만료(5분)보다 김'),
    pytest.param(('auth.session_idle_min', 5), ('ui.session_refresh_sec', 300), '세션 갱신 주기가 유휴 만료와 같음 (엄격히 작아야 함)'),
    pytest.param(('detect.default_window_sec', 86400), ('detect.time_window_max_sec', 60), 'default 시간 창이 최대 시간 창보다 큼'),
    pytest.param(('report.timeout_ms', 1000), ('system.heartbeat_stale_sec', 10), 'stale 기준이 heartbeat 주기(10초) 이하'),
    pytest.param(('report.timeout_ms', 1000), ('report.max_live_hours', 0), '0 이면 진행 중 기간 보고서가 항상 503'),
    pytest.param(('report.timeout_ms', 1000), ('report.max_live_hours', 1), '1 이어도 현재 시각 + 집계 지연 시각이 늘 원본'),
])
def test_cross_key_rules(keep, db, app, mk_user, first, second, why):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    if first[0] != 'report.timeout_ms':
        prep = {'auth.session_idle_min': ('ui.session_refresh_sec', 10), 'detect.default_window_sec': ('detect.time_window_max_sec', 86400)}
        if first[0] in prep:
            assert put(ad, *prep[first[0]]).status_code == 200
        assert put(ad, *first).status_code == 200
    assert put(ad, *second).status_code == 400, why


def test_max_live_hours_minimum_is_two(db):
    lo = db.execute("SELECT min_value FROM system_setting WHERE setting_key = 'report.max_live_hours'").fetchone()['min_value']
    assert int(lo) >= 2


def test_refresh_min_above_refresh_rejected(keep, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    assert put(ad, 'dashboard.refresh_sec', 10).status_code == 200
    assert put(ad, 'dashboard.refresh_min_sec', 300).status_code == 400
    assert put(ad, 'dashboard.refresh_min_sec', 10).status_code == 200


def test_password_length_pair(keep, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    # 범위상 min ≤ 64 ≤ max 이라 쌍 검사에 걸리지 않지만, 직접 어긋난 값이 들어 있어도 PUT 이 500 을 내지 않는다
    db.execute("UPDATE system_setting SET setting_value = '500' WHERE setting_key = 'auth.password_min_length'")
    settings.clear_cache()
    r = put(ad, 'auth.password_max_length', 64)
    assert r.status_code in (200, 400)


# ───────── 캐시 ─────────

def test_cache_ttl_and_put_invalidation(keep, db, app, mk_user, monkeypatch):
    assert Config.SETTINGS_CACHE_SEC == 60
    monkeypatch.setitem(app.config, 'SETTINGS_CACHE_SEC', 1.0)
    ad, _ = as_role(app, mk_user, 'ADMIN')
    old = setting('ui.alert_poll_sec')
    c = connect(app.config)
    try:
        with app.app_context():
            settings.clear_cache()
            assert settings.get(c, 'ui.alert_poll_sec') == old
            db.execute("UPDATE system_setting SET setting_value = %s WHERE setting_key = 'ui.alert_poll_sec'", (jsonb(old + 1),))
            assert settings.get(c, 'ui.alert_poll_sec') == old                      # 다른 프로세스처럼 DB 직접 변경: 캐시 시간 동안 이전 값
            _time.sleep(1.2)
            assert settings.get(c, 'ui.alert_poll_sec') == old + 1                  # 캐시 시간이 지나면 반영
    finally:
        c.close()
    assert put(ad, 'ui.alert_poll_sec', old + 2).json['applied_within_sec'] == 1        # (요청 컨텍스트 밖에서 호출해 커밋까지 끝낸다)
    c = connect(app.config)
    try:
        with app.app_context():
            assert settings.get(c, 'ui.alert_poll_sec') == old + 2                  # 이 프로세스는 바로 (캐시 시간 전)
    finally:
        c.close()


# ───────── 경보 정책 ─────────

def test_alert_policy_threshold_effect(keep, env, db, cfg, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    tgt = mk_target(db, active=False)
    rid = mk_rule(db, method='CONDITION', group_by='SOURCE_IP', severity='MEDIUM')
    n0 = db.execute("SELECT count(*) AS n FROM threat_event WHERE severity = 'MEDIUM' "
                    "AND detected_at >= now() - interval '1 hour'").fetchone()['n']
    r = ad.put('/api/settings/alert-policy', json={'content': [
        {'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': 3, 'threshold_window_sec': 3600}]})
    assert r.status_code == 200
    got = []
    for i in range(1, 5):
        ev(db, tgt, source_ip=f'198.18.252.{i}')
        assert detect.run_once(cfg)['created'] == 1
        got.append(alert_of(db, threats_of(db, rid)[-1]['threat_id']) is not None)
    assert got == [n0 + i >= 3 for i in range(1, 5)], (n0, got)                     # 같은 등급 위협이 3건 되는 순간부터 경보
    # 정책 변경 이력 · 변화 없는 저장은 이력 없음
    rows = db.execute("SELECT * FROM admin_audit_log WHERE target_table = 'alert_policy' AND target_id = 'MEDIUM' "
                      "ORDER BY audit_id DESC LIMIT 1").fetchone()
    assert rows['after_value']['alert_mode'] == 'THRESHOLD' and rows['after_value']['threshold_count'] == 3
    n = db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE target_table = 'alert_policy'").fetchone()['n']
    assert ad.put('/api/settings/alert-policy', json={'content': [
        {'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': 3, 'threshold_window_sec': 3600}]}).status_code == 200
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE target_table = 'alert_policy'").fetchone()['n'] == n


def test_alert_policy_is_all_or_nothing_and_type_confusion(keep, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    before = ad.get('/api/settings/alert-policy').json['content']
    bad = {'content': [{'severity': 'MEDIUM', 'alert_mode': 'NONE'}, {'severity': 'BOGUS', 'alert_mode': 'NONE'}]}
    assert ad.put('/api/settings/alert-policy', json=bad).status_code == 400
    assert ad.get('/api/settings/alert-policy').json['content'] == before            # 앞의 유효한 항목도 반영되지 않는다
    thr = {'severity': 'LOW', 'alert_mode': 'THRESHOLD'}
    for extra in ({'threshold_count': 3.0, 'threshold_window_sec': 3600}, {'threshold_count': '3', 'threshold_window_sec': 3600},
                  {'threshold_count': True, 'threshold_window_sec': 3600}, {'threshold_count': None, 'threshold_window_sec': 3600},
                  {'threshold_count': 3, 'threshold_window_sec': 3600.5}, {'threshold_count': [3], 'threshold_window_sec': 3600},
                  {'threshold_count': 10 ** 30, 'threshold_window_sec': 3600}):
        assert ad.put('/api/settings/alert-policy', json={'content': [thr | extra]}).status_code == 400, extra
    for body in ({'content': 'x'}, {'content': {}}, {'content': [1]}, {'content': [None]}, {'content': [{'severity': ['LOW'],
                 'alert_mode': 'NONE'}]}, {'content': [{'severity': 'LOW', 'alert_mode': ['NONE']}]},
                 {'content': [{'severity': 'LOW', 'alert_mode': 'none'}]}, [], 'x', {}):
        assert ad.put('/api/settings/alert-policy', json=body).status_code == 400, body
    assert ad.get('/api/settings/alert-policy').json['content'] == before
    assert app.test_client().get('/api/settings/alert-policy').status_code == 401


# ───────── 화면 설정 경합 · 검증 ─────────

def test_preferences_race_with_dashboard_prefs(app, mk_user, db):
    _, u = as_role(app, mk_user, 'ANALYST')                       # 설정 행이 아직 없는 새 사용자
    cols = list(sysconfig.LIST_COLUMN_KEYS)
    widgets = ['collect', 'events', 'trend', 'top_ips']
    jobs = [('/api/settings/preferences', {'list_columns': {c: False}}) for c in cols[:3]] + \
           [('/api/settings/preferences', {'theme': 'dark'})] + \
           [('/api/dashboard/preferences', {'widgets': {w: False}}) for w in widgets[:3]] + \
           [('/api/dashboard/preferences', {'period': '7d'})]
    clients = [second_session(app, u) for _ in jobs]
    bar, codes = threading.Barrier(len(jobs)), [None] * len(jobs)

    def work(i):
        bar.wait()
        codes[i] = clients[i].put(jobs[i][0], json=jobs[i][1]).status_code
    ts = [threading.Thread(target=work, args=(i,)) for i in range(len(jobs))]
    [t.start() for t in ts]
    [t.join(60) for t in ts]
    assert codes == [200] * len(jobs)
    s = clients[0].get('/api/settings/preferences').json
    d = clients[0].get('/api/dashboard/preferences').json
    assert s['theme'] == 'dark' and sorted(k for k, v in s['list_columns'].items() if not v) == sorted(cols[:3])
    assert d['period'] == '7d' and sorted(k for k, v in d['widgets'].items() if not v) == sorted(widgets[:3])
    assert db.execute('SELECT count(*) AS n FROM user_preference WHERE user_id = %s', (u['user_id'],)).fetchone()['n'] == 1


def test_dashboard_prefs_first_does_not_pick_theme(app, mk_user):
    """대시보드 설정이 먼저 행을 만들어도 테마는 기본값(system) 이다 (DB 칸 기본값이 테마 선택으로 보이지 않는다)."""
    c, _ = as_role(app, mk_user, 'ANALYST')
    assert c.put('/api/dashboard/preferences', json={'period': '1h'}).status_code == 200
    assert c.get('/api/settings/preferences').json['theme'] == 'system'


def test_preferences_validation_and_garbage(app, mk_user, db):
    c, u = as_role(app, mk_user, 'VIEWER')
    p = '/api/settings/preferences'
    assert c.put(p, json={'theme': None}).status_code == 200 and c.get(p).json['theme'] == 'system'
    for bad in ({'theme': None, 'list_columns': None}, {'list_columns': {'severity': None}}, {'list_columns': {'severity': 1}},
                {'list_columns': {'severity': 'true'}}, {'list_columns': {'SEVERITY': True}}, {'theme': 'Dark'},
                {'theme': ''}, {'theme': 1}, {'theme': {'a': 1}}, {'extra': 1}, {'list_columns': {'': True}}):
        assert c.put(p, json=bad).status_code == 400, bad
    assert c.put(p, data='[1]', content_type='application/json').status_code == 400
    assert c.put(p, json={'list_columns': {f'k{i}': True for i in range(50000)}}).status_code in (400, 413)
    c.put(p, json={'theme': 'light'})
    db.execute("UPDATE user_preference SET list_columns = '[1,2]'::jsonb WHERE user_id = %s", (u['user_id'],))
    r = c.get(p)
    assert r.status_code == 200 and all(r.json['list_columns'].values())
    db.execute("UPDATE user_preference SET list_columns = '{\"severity\": \"no\", \"zzz\": 1}'::jsonb WHERE user_id = %s", (u['user_id'],))
    r = c.get(p).json
    assert r['list_columns']['severity'] is True and 'zzz' not in r['list_columns']


# ───────── 보관 기간 정리 ─────────

@pytest.fixture
def purge_cleanup(db, keep):
    """정리 시험이 남긴 20개월 전 달 · 1990 · 2040 행과 파티션을 끝에 치운다 (정리 함수로 지우고 남은 것은 직접)."""
    db.execute("UPDATE system_setting SET setting_value = '90' WHERE setting_key = 'log.retention_days'")
    settings.clear_cache()
    yield
    c = connect(run.app.config)
    try:
        retention.run(c, now=purge_now())
    finally:
        c.close()
    db.execute("DELETE FROM normalized_event WHERE event_time >= '2035-01-01'")
    db.execute("DELETE FROM raw_log WHERE received_at >= '2035-01-01'")
    db.execute('DELETE FROM stat_hour_state WHERE bucket_hour < %s', (NEXT_MONTH,))


def dry(now_cutoff):
    """cutoff 가 now_cutoff 가 되도록 (cutoff = now − 90일) 미리 보기."""
    c = connect(run.app.config)
    try:
        return retention.run(c, dry_run=True, now=now_cutoff + timedelta(days=90))
    finally:
        c.close()


def parts(res):
    return {p['partition'] for p in res['partitions']}


@pytest.mark.parametrize('cutoff,dropped,stat_cutoff', [
    (NEXT_MONTH - timedelta(seconds=1), False, f'{OLD_MONTH:%Y-%m-%d}T00:00:00.000Z'),
    (NEXT_MONTH, True, f'{NEXT_MONTH:%Y-%m-%d}T00:00:00.000Z'),
    ((NEXT_MONTH - timedelta(seconds=1)).astimezone(KST), False, f'{OLD_MONTH:%Y-%m-%d}T00:00:00.000Z'),   # KST 표기 (= UTC 월말 23:59:59)
    (NEXT_MONTH.astimezone(KST), True, f'{NEXT_MONTH:%Y-%m-%d}T00:00:00.000Z'),                              # KST 09:00 = UTC 월초 00:00
    (NEXT_MONTH + timedelta(microseconds=1), True, f'{NEXT_MONTH:%Y-%m-%d}T00:00:00.000Z'),
])
def test_purge_cutoff_utc_month_boundary(purge_cleanup, old_partitions, db, cutoff, dropped, stat_cutoff):
    db.execute("INSERT INTO stat_hour_state (bucket_hour, aggregated_at) VALUES (%s, now()) ON CONFLICT DO NOTHING",
               (NEXT_MONTH - timedelta(hours=1),))
    res = dry(cutoff)
    assert (OLD_NAMES[0] in parts(res)) is dropped and (OLD_NAMES[1] in parts(res)) is dropped
    assert res['stat_cutoff'] == stat_cutoff and res['dry_run'] is True
    assert (res['stat_rows']['stat_hour_state'] >= 2) is dropped and (res['stat_rows']['stat_hour_state'] == 0) is (not dropped)
    assert db.execute('SELECT to_regclass(%s) IS NOT NULL AS b', (OLD_NAMES[0],)).fetchone()['b']      # 미리 보기는 그대로


def test_purge_default_partition_rows(purge_cleanup, old_partitions, db, app):
    t = mk_target(db, active=False)
    old_at, future_at = datetime(1990, 6, 1, tzinfo=UTC), datetime(2040, 1, 1, tzinfo=UTC)
    for at in (old_at, future_at):
        mk_event(db, t, mk_raw(db, t, 'd ' + uid(), received_at=at), event_time=at)
    cutoff = NEXT_MONTH
    res = dry(cutoff)
    assert res['default_rows'].get('normalized_event', 0) >= 1 and res['default_rows'].get('raw_log', 0) >= 1
    c = connect(app.config)
    try:
        real = retention.run(c, now=purge_now())
    finally:
        c.close()
    assert real['default_rows']['normalized_event'] >= 1
    n = lambda tbl, col, cond: db.execute(f"SELECT count(*) AS n FROM {tbl} WHERE {col} {cond}").fetchone()['n']   # noqa: E731
    lim = f"< '{NEXT_MONTH:%Y-%m-%d}'"
    assert n('normalized_event_default', 'event_time', lim) == 0 and n('raw_log_default', 'received_at', lim) == 0
    assert n('normalized_event', 'event_time', ">= '2040-01-01'") >= 1                    # 기준 이후 DEFAULT 행은 남는다
    assert n('raw_log', 'received_at', ">= '2040-01-01'") >= 1


def test_purge_keeps_links_and_counts_purged_logs(cur, purge_cleanup, old_partitions, db, app, mk_user):
    t = mk_target(db, active=False)
    at = OLD_MONTH + timedelta(days=20)
    raw_old = mk_raw(db, t, 'o ' + uid(), received_at=at)
    ev_old = mk_event(db, t, raw_old, event_time=at)
    now = now_utc() - timedelta(minutes=1)
    raw_new = mk_raw(db, t, 'n ' + uid(), received_at=now)
    ev_new = mk_event(db, t, raw_new, event_time=now)
    rid = mk_rule(db, method='CONDITION')
    tid = db.execute(
        """
        INSERT INTO threat_event (threat_no, rule_id, rule_version, first_event_time, last_event_time, group_key, log_type_code,
                                  severity, original_severity, evidence, event_count)
        VALUES (%s, %s, 1, %s, %s, 'k', 'AUTH', 'LOW', 'LOW', '{}'::jsonb, 2) RETURNING threat_id
        """, ('T-' + uid() * 2, rid, at, now)).fetchone()['threat_id']
    for e, raw in ((ev_old, raw_old), (ev_new, raw_new)):
        db.execute('INSERT INTO threat_event_link (threat_id, event_id, event_time, raw_log_id) VALUES (%s, %s, %s, %s)',
                   (tid, e['event_id'], e['event_time'], raw[0]))
    an, _ = as_role(app, mk_user, 'ANALYST')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    d0 = an.get(f'/api/threats/{tid}').json
    assert d0['linked_log_count'] == 2 and d0['purged_log_count'] == 0
    before = protected_counts(db)
    c = connect(app.config)
    try:
        real = retention.run(c, now=purge_now())
    finally:
        c.close()
    assert OLD_NAMES[1] in parts(real)
    after = protected_counts(db)
    assert {k: v for k, v in after.items() if k != 'admin_audit_log'} == {k: v for k, v in before.items() if k != 'admin_audit_log'}
    for client in (an, vw):
        d = client.get(f'/api/threats/{tid}').json
        assert d['linked_log_count'] == 2 and d['purged_log_count'] == 1                  # 연결은 남고 사라진 원본 수만 센다
        assert len(d['logs']) == 1
    a = an.get(f'/api/analysis/threats/{tid}')
    assert a.status_code == 200 and a.json['purged_log_count'] == 1
    assert an.get(f'/api/analysis/threats/{tid}/related?by=ip').status_code in (200, 400)


def test_purge_lock_blocks_second_runner_and_cli(purge_cleanup, old_partitions, db, app, cfg):
    key = int(setting('log.purge_lock_key'))
    now = purge_now()
    holder = connect(cfg)
    try:
        assert holder.execute('SELECT pg_try_advisory_lock(%s) AS ok', (key,)).fetchone()['ok']
        c = connect(cfg)
        try:
            assert retention.run(c, now=now) == {'skipped': True}
        finally:
            c.close()
        r = app.test_cli_runner().invoke(args=['purge'])
        assert r.exit_code != 0 and '정리 중' in r.output
        assert db.execute('SELECT to_regclass(%s) IS NOT NULL AS b', (OLD_NAMES[0],)).fetchone()['b']      # 아무것도 지우지 않음
        # 자동 실행: 잠금 때문에 건너뛴 날은 '완료'로 표시하지 않고, 시도 간격 뒤 다시 시도한다
        db.execute('DELETE FROM parse_cursor WHERE name = ANY(%s)', ([retention.DONE, retention.TRY],))
        db.execute("UPDATE system_setting SET setting_value = '\"00:00\"' WHERE setting_key = 'log.purge_time'")
        settings.clear_cache()
        assert retention.run_due(cfg) == {'skipped': True}
        assert db.execute('SELECT 1 FROM parse_cursor WHERE name = %s', (retention.DONE,)).fetchone() is None
        assert retention.run_due(cfg) is None                               # 시도 간격(log.purge_retry_min) 안
    finally:
        holder.execute('SELECT pg_advisory_unlock(%s)', (key,))
        holder.close()
    db.execute("UPDATE parse_cursor SET updated_at = now() - interval '1 hour' WHERE name = %s", (retention.TRY,))
    res = retention.run_due(cfg)                                            # 잠금이 풀리고 간격이 지나면 다시 → 끝나면 완료 표시
    assert res and res['skipped'] is False and res['complete'] is True
    assert db.execute('SELECT last_id FROM parse_cursor WHERE name = %s', (retention.DONE,)).fetchone()['last_id'] == \
        int(datetime.now(KST).strftime('%Y%m%d'))
    assert retention.run_due(cfg) is None                                   # 오늘은 끝남
    db.execute('DELETE FROM parse_cursor WHERE name = ANY(%s)', ([retention.DONE, retention.TRY],))


def test_run_due_attempt_cap(purge_cleanup, db, cfg):
    db.execute('DELETE FROM parse_cursor WHERE name = ANY(%s)', ([retention.DONE, retention.TRY],))
    db.execute("UPDATE system_setting SET setting_value = '\"00:00\"' WHERE setting_key = 'log.purge_time'")
    settings.clear_cache()
    day = int(datetime.now(KST).strftime('%Y%m%d'))
    mx = int(setting('log.purge_max_attempts'))
    db.execute("INSERT INTO parse_cursor (name, last_id, updated_at) VALUES (%s, %s, now() - interval '1 day')", (retention.TRY, day * 100 + mx))
    assert retention.run_due(cfg) is None                                   # 하루 최대 시도 횟수를 채움
    db.execute("UPDATE parse_cursor SET last_id = %s WHERE name = %s", ((day - 1) * 100 + mx, retention.TRY))
    res = retention.run_due(cfg)                                            # 어제 기록이면 오늘은 새로 센다
    assert res is not None and res['skipped'] is False
    db.execute('DELETE FROM parse_cursor WHERE name = ANY(%s)', ([retention.DONE, retention.TRY],))


def test_purge_skips_partition_on_lock_timeout(purge_cleanup, old_partitions, db, cfg, override):
    override('log.purge_lock_timeout_ms', 200)
    holder = connect(cfg)
    try:
        holder.execute('SELECT count(*) FROM raw_log WHERE received_at >= %s AND received_at < %s', (OLD_MONTH, NEXT_MONTH))   # 열린 트랜잭션이 이 파티션을 읽는 중 (DROP 이 기다림)
        c = connect(cfg)
        try:
            t0 = _time.monotonic()
            res = retention.run(c, now=purge_now())
        finally:
            c.close()
        assert _time.monotonic() - t0 < 30
        assert [x['partition'] for x in res['skipped_partitions']] == [OLD_NAMES[0]] and res['complete'] is False
        assert set(OLD_NAMES[1:]) <= parts(res)          # 나머지는 지운다
        a = db.execute("SELECT summary FROM admin_audit_log WHERE action = 'PURGE' ORDER BY audit_id DESC LIMIT 1").fetchone()
        assert '다음에 다시' in a['summary']
    finally:
        holder.rollback()
        holder.close()
    c = connect(cfg)
    try:
        res = retention.run(c, now=purge_now())
    finally:
        c.close()
    assert res['complete'] is True and OLD_NAMES[0] in parts(res)


def test_purge_two_runners_race(purge_cleanup, old_partitions, db, cfg):
    now = purge_now()
    n0 = db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE action = 'PURGE'").fetchone()['n']
    bar, out, err = threading.Barrier(3), [None] * 3, []

    def work(i):
        c = connect(cfg)
        try:
            bar.wait()
            out[i] = retention.run(c, now=now)
        except Exception as e:  # noqa: BLE001
            err.append(repr(e))
        finally:
            c.close()
    ts = [threading.Thread(target=work, args=(i,)) for i in range(3)]
    [t.start() for t in ts]
    [t.join(60) for t in ts]
    assert err == [] and None not in out
    dropped = [p for r in out if not r.get('skipped') for p in r['partitions']]
    assert sorted(p['partition'] for p in dropped if p['partition'].endswith(f'{OLD_MONTH:%Y_%m}')) == sorted(OLD_NAMES)              # 한 번만 지워진다
    audits = db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE action = 'PURGE'").fetchone()['n'] - n0
    assert audits == len([r for r in out if not r.get('skipped')])                            # 실행한 만큼만 감사


def test_purge_minimum_even_with_direct_bad_value(purge_cleanup, db, cfg):
    db.execute("UPDATE system_setting SET setting_value = '0' WHERE setting_key = 'log.retention_days'")
    settings.clear_cache()
    c = connect(cfg)
    try:
        res = retention.run(c, dry_run=True)
        assert datetime.fromisoformat(res['cutoff'].replace('Z', '+00:00')) <= now_utc() - timedelta(days=7) + timedelta(minutes=1)
        assert all(not p['partition'].endswith(now_utc().strftime('%Y_%m')) for p in res['partitions'])
    finally:
        c.close()


# ───────── 보관 기간 단축 예약 (Q6 a) ─────────

def pending_rows(db):
    return db.execute('SELECT * FROM setting_pending_change ORDER BY setting_key').fetchall()


def actions(db, key):
    return [r['action'] for r in db.execute("SELECT action FROM admin_audit_log WHERE target_table = 'system_setting' "
                                            "AND target_id = %s ORDER BY audit_id", (key,)).fetchall()]


def test_retention_reduction_is_scheduled_not_applied(keep, db, app, mk_user):
    ad, admin = as_role(app, mk_user, 'ADMIN')
    assert put(ad, 'log.retention_days', 120).status_code == 200
    delay = int(setting('log.retention_reduce_delay_days'))
    n0 = len(actions(db, 'log.retention_days'))
    r = put(ad, 'log.retention_days', 30)
    assert r.status_code == 202 and setting('log.retention_days') == 120                      # 값은 그대로
    p = r.json['pending']
    assert p['new_value'] == 30 and p['requested_by'] == admin['login_id'] and f'{delay}일 뒤' in r.json['message']
    eff = datetime.fromisoformat(p['effective_at'].replace('Z', '+00:00'))
    assert abs((eff - (now_utc() + timedelta(days=delay))).total_seconds()) < 120
    assert actions(db, 'log.retention_days')[n0:] == ['RETENTION_REDUCE']
    item = next(x for x in ad.get('/api/settings').json['content'] if x['key'] == 'log.retention_days')
    assert item['value'] == 120 and item['pending']['new_value'] == 30
    # 더 줄이면 예약을 바꾼다 (한 건만)
    r = put(ad, 'log.retention_days', 20)
    assert r.status_code == 202 and '기존 예약 교체' in db.execute(
        "SELECT summary FROM admin_audit_log WHERE action = 'RETENTION_REDUCE' ORDER BY audit_id DESC LIMIT 1").fetchone()['summary']
    assert [x['new_value'] for x in pending_rows(db)] == [20]
    # 같은 값 · 늘리기는 바로 적용하고 예약은 취소
    assert put(ad, 'log.retention_days', 200).status_code == 200 and pending_rows(db) == []
    assert setting('log.retention_days') == 200 and actions(db, 'log.retention_days')[-2:] == ['CANCEL', 'UPDATE']
    # 유예 일수를 줄이는 것도 같은 유예
    assert put(ad, 'log.retention_reduce_delay_days', 30).status_code == 200
    r = put(ad, 'log.retention_reduce_delay_days', 1)
    assert r.status_code == 202 and setting('log.retention_reduce_delay_days') == 30
    # 다른 설정은 줄여도 바로
    assert put(ad, 'ui.alert_poll_sec', 100).status_code == 200 and put(ad, 'ui.alert_poll_sec', 50).status_code == 200
    assert setting('ui.alert_poll_sec') == 50


def test_pending_cancel_and_roles(keep, db, app, mk_user):
    ad1, _ = as_role(app, mk_user, 'ADMIN')
    ad2, _ = as_role(app, mk_user, 'ADMIN')
    an, _ = as_role(app, mk_user, 'ANALYST')
    put(ad1, 'log.retention_days', 100)
    assert put(ad1, 'log.retention_days', 40).status_code == 202
    assert an.delete('/api/settings/log.retention_days/pending').status_code == 403
    assert put(an, 'log.retention_days', 10).status_code == 403
    assert app.test_client().delete('/api/settings/log.retention_days/pending').status_code == 401
    assert ad2.delete('/api/settings/ui.alert_poll_sec/pending').status_code == 404          # 예약이 없는 키
    r = ad2.delete('/api/settings/log.retention_days/pending')                                # 다른 ADMIN 도 취소
    assert r.status_code == 200 and r.json['setting']['pending'] is None and pending_rows(db) == []
    assert actions(db, 'log.retention_days')[-1] == 'CANCEL' and setting('log.retention_days') == 100
    assert ad2.delete('/api/settings/log.retention_days/pending').status_code == 404
    assert ad2.delete('/api/settings/nope.key/pending').status_code == 404


def test_due_reduction_is_applied_by_requester_audit(keep, db, app, mk_user, cfg):
    ad, admin = as_role(app, mk_user, 'ADMIN')
    put(ad, 'log.retention_days', 100)
    assert put(ad, 'log.retention_days', 50).status_code == 202
    c = connect(cfg)
    try:
        assert sysconfig.apply_due_changes(c) == 0                                           # 예약 시각 전
        c.commit()
        assert setting('log.retention_days') == 100
        db.execute("UPDATE setting_pending_change SET effective_at = now() - interval '1 minute'")
        assert sysconfig.apply_due_changes(c) == 1
        c.commit()
    finally:
        c.close()
    settings.clear_cache()
    assert setting('log.retention_days') == 50 and pending_rows(db) == []
    a = db.execute("SELECT * FROM admin_audit_log WHERE target_id = 'log.retention_days' AND action = 'UPDATE' "
                   "ORDER BY audit_id DESC LIMIT 1").fetchone()
    assert a['user_id'] == admin['user_id'] and a['before_value'] == {'value': 100} and a['after_value'] == {'value': 50}
    assert '보관 기간 단축 적용' in a['summary']


def test_retention_run_applies_due_reduction_first(keep, purge_cleanup, db, app, mk_user, cfg):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    put(ad, 'log.retention_days', 100)
    put(ad, 'log.retention_days', 60)
    db.execute("UPDATE setting_pending_change SET effective_at = now() - interval '1 minute'")
    c = connect(cfg)
    try:
        res = retention.run(c, dry_run=True)                   # 미리 보기도 예약을 먼저 적용하고 새 값으로 기준을 잡는다
    finally:
        c.close()
    settings.clear_cache()
    assert setting('log.retention_days') == 60
    cut = datetime.fromisoformat(res['cutoff'].replace('Z', '+00:00'))
    assert abs((now_utc() - timedelta(days=60) - cut).total_seconds()) < 120


def test_self_alert_event_and_rule_exist(db):
    assert db.execute("SELECT 1 FROM event_type WHERE event_type_code = 'siren_retention_reduce'").fetchone()
    r = db.execute("SELECT is_active, severity FROM detection_rule WHERE event_type_code = 'siren_retention_reduce' "
                   "AND deleted_at IS NULL").fetchone()
    assert r and r['is_active'] is True and r['severity'] in ('HIGH', 'CRITICAL')


# ───────── 감사 · 이력 ─────────

def mk_audit(db, menu, before=None, after=None, summary='s'):
    db.execute("INSERT INTO admin_audit_log (user_id, menu, action, target_table, target_id, before_value, after_value, summary) "
               "VALUES (NULL, %s, 'UPDATE', 't', '1', %s, %s, %s)", (menu, jsonb(before), jsonb(after), summary))


def audit_of(ad, menu, **q):
    r = ad.get('/api/system/audit-log', query_string={'from': today(), 'to': today(), 'menu': menu, **q})
    assert r.status_code == 200, r.json
    return r.json['content']


SECRET = 'hunter2-' + uid()


def test_audit_masks_secret_keys_and_truncates(db, app, mk_user, override):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    menu = 'zt-menu-' + uid()
    flat = {k: SECRET for k in ('password', 'new_password', 'old_password', 'password_hash', 'secret', 'client_secret', 'token',
                                'access_token', 'api_token', 'credential', 'api_credential_ref', 'Passwd', 'SECRET_KEY')}
    mk_audit(db, menu, before=flat, after={'ok': 1, 'nested': {'password': SECRET, 'x': 1}})
    row = audit_of(ad, menu)[0]
    assert SECRET not in json.dumps(row, ensure_ascii=False)
    assert row['before']['password'] == '***' and row['after']['ok'] == 1 and row['after']['nested']['password'] == '***'
    override('system.audit_value_max_chars', 100)
    mk_audit(db, menu + 'b', after={'password': SECRET, 'pad': 'x' * 500})
    r = audit_of(ad, menu + 'b')[0]['after']
    assert r['_truncated'] is True and len(r['preview']) == 100 and SECRET not in r['preview']


def test_audit_masks_secrets_inside_lists(db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    menu = 'zt-menu-' + uid()
    mk_audit(db, menu, after=[{'password': SECRET}], before={'users': [{'api_credential_ref': SECRET}]})
    assert SECRET not in json.dumps(audit_of(ad, menu)[0], ensure_ascii=False)


@pytest.mark.parametrize('name', ['api_key', 'apikey', 'api-key', 'authorization', 'private_key', 'cookie', 'session_id', 'Set-Cookie',
                                  'pwd'])
def test_audit_masks_other_secret_like_names(db, app, mk_user, name):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    menu = 'zt-menu-' + uid()
    mk_audit(db, menu, after={name: SECRET})
    assert SECRET not in json.dumps(audit_of(ad, menu)[0], ensure_ascii=False)


def test_history_period_paging_filters(db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    for path in ('/api/system/audit-log', '/api/system/login-history'):
        assert an.get(f'{path}?from=bad').status_code == 403                       # 권한 검사가 먼저
        assert app.test_client().get(path).status_code == 401
    ad, admin = as_role(app, mk_user, 'ADMIN')
    d = today()
    days = int(setting('ui.raw_search_max_days'))
    old = (datetime.now(KST) - timedelta(days=days + 2)).date().isoformat()
    for path in ('/api/system/audit-log', '/api/system/login-history'):
        for q in ('', f'?from={d}', f'?to={d}', '?from=bad&to=bad', f'?from={d}&to=2000-01-01', f'?from={old}&to={d}',
                  f'?from={d}&to={d}&page=abc', f'?from={d}&to={d}&size=abc', f'?from={d}&to={d}&page=1000000&size=200',
                  f'?from={d}&to={d}&page=1.5'):
            assert ad.get(path + q).status_code == 400, (path, q)
        r = ad.get(f'{path}?from={d}&to={d}&page=-2&size=9999').json
        assert (r['page'], r['size']) == (0, 200)
        assert ad.get(f"{path}?from={d}&to={d}&{'actor' if 'audit' in path else 'login_id'}=%27%20OR%201%3D1%20--").json['total'] == 0
        assert ad.get(f"{path}?from={d}&to={d}&{'actor' if 'audit' in path else 'login_id'}=%25").json['total'] == 0   # % 는 글자 그대로
    r = ad.get(f'/api/system/audit-log?from={d}&to={d}&size=200').json
    ids = [x['audit_id'] for x in r['content']]
    assert ids == sorted(ids, reverse=True) and isinstance(r['menus'], list)          # 최신순
    h = ad.get(f"/api/system/login-history?from={d}&to={d}&size=200").json['content']
    assert [x['history_id'] for x in h] == sorted((x['history_id'] for x in h), reverse=True)
    assert ad.get(f'/api/system/login-history?from={d}&to={d}&login_id={"x" * 5000}').status_code == 200


# ───────── 상태 ─────────

def test_status_boundaries_and_setting_effect(db, app, mk_user, override):
    rows = {'ZT_A': ('UP', 45), 'ZT_B': ('DEGRADED', 1), 'ZT_C': ('UP', -3600)}
    for code, (st, age) in rows.items():
        db.execute("INSERT INTO service_status (service_code, name, status, last_heartbeat_at) "
                   "VALUES (%s, %s, %s, now() - make_interval(secs => %s))", (code, code, st, age))
    try:
        vw, _ = as_role(app, mk_user, 'VIEWER')
        override('system.heartbeat_stale_sec', 60)
        s = {x['service_code']: x for x in vw.get('/api/system/status').json['services']}
        assert s['ZT_A']['healthy'] is True and s['ZT_B']['healthy'] is False and s['ZT_B']['stale'] is False
        assert s['ZT_C']['stale'] is False                                            # 미래 시각(시계 차이)은 오래된 것이 아님
        override('system.heartbeat_stale_sec', 30)                                    # 설정 변경이 바로 판정에 반영
        s = {x['service_code']: x for x in vw.get('/api/system/status').json['services']}
        assert s['ZT_A']['healthy'] is False and s['ZT_A']['stale'] is True
        r = vw.get('/api/system/status').json
        assert r['stale_sec'] == 30 and {'WEB', 'DATABASE'} <= set(s) and r["version"] == open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")).read().strip()
        assert app.test_client().get('/api/system/status').status_code == 401
    finally:
        db.execute("DELETE FROM service_status WHERE service_code LIKE 'ZT_%%'")

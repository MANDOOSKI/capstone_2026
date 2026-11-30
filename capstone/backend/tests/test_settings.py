"""영역 8 시스템 설정: 설정값 검증 · 읽기 전용 키 · ADMIN 전용 · 감사 전/후 · 경보 정책(검증 · 새 위협에 적용) ·
화면 설정(검증 · 사용자 분리 · 대시보드 설정과 덮어쓰기 없음) · 보관 기간 정리(dry-run · 실제 DROP · 집계 정리 · 보호 테이블) ·
서비스 상태(heartbeat 지연) · 작업/로그인 이력 필터 · 저장 공간."""
from datetime import datetime, timedelta, timezone

import pytest

import run
from conftest import do_login, mk_target, setting
from database.db import connect, jsonb
from detectsupport import alert_of, cur, env, ev, mk_rule, override, threats_of, uid  # noqa: F401
from logsupport import mk_event, mk_raw
from services import detect, retention, settings, sysconfig
from services.common import KST, now_utc

_c = connect(run.app.config)
HAS_13 = _c.execute("SELECT to_regproc('purge_targets') IS NOT NULL AND EXISTS (SELECT 1 FROM information_schema.columns "
                    "WHERE table_name = 'system_setting' AND column_name = 'editable') AS b").fetchone()['b']
_c.close()
pytestmark = pytest.mark.skipif(not HAS_13, reason='database/13_settings.sql 미적용 (init_db.sh 로 적용 필요)')
UTC = timezone.utc


def as_role(app, mk_user, role):
    u = mk_user(role)
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    return c, u


def today():
    return datetime.now(KST).date().isoformat()


@pytest.fixture
def keep(db):
    """테스트가 바꾼 설정값 · 경보 정책을 되돌린다."""
    values = {r['setting_key']: r['setting_value'] for r in db.execute('SELECT setting_key, setting_value FROM system_setting')}
    policy = db.execute('SELECT * FROM alert_policy').fetchall()
    db.execute('DELETE FROM setting_pending_change')
    yield
    db.execute('DELETE FROM setting_pending_change')
    for k, v in values.items():
        db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s AND setting_value <> %s',
                   (jsonb(v), k, jsonb(v)))
    for p in policy:
        db.execute('UPDATE alert_policy SET alert_mode = %s, threshold_count = %s, threshold_window_sec = %s '
                   'WHERE severity = %s', (p['alert_mode'], p['threshold_count'], p['threshold_window_sec'], p['severity']))
    settings.clear_cache()


def put(c, key, value):
    return c.put(f'/api/settings/{key}', json={'value': value})


# ───────── 설정값 ─────────

def test_every_key_has_metadata(app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    r = ad.get('/api/settings')
    assert r.status_code == 200 and r.json['applied_within_sec'] == int(run.app.config['SETTINGS_CACHE_SEC'])
    items = {x['key']: x for x in r.json['content']}
    missing = [k for k, x in items.items() if x['value_type'] is None]
    assert missing == []
    for k in ('detect.advisory_lock_key', 'dashboard.stat_lock_key', 'log.purge_lock_key', 'report.font_path',
              'report.font_index', 'parse.self_target_name'):
        assert items[k]['editable'] is False, k
    assert items['log.retention_days']['min_value'] == 7 and items['log.purge_time']['value_type'] == 'time'


@pytest.mark.parametrize('key,value,status', [
    ('log.retention_days', 6, 400), ('log.retention_days', 3651, 400), ('log.retention_days', '90', 400),
    ('log.retention_days', True, 400), ('log.retention_days', 90.5, 400), ('log.retention_days', 3650, 200),
    ('log.purge_time', '24:00', 400), ('log.purge_time', '3:00', 400), ('log.purge_time', 300, 400),
    ('log.purge_time', '04:30', 200),
    ('detect.advisory_lock_key', 1, 400), ('report.font_path', '/etc/passwd', 400), ('parse.default_timezone', 'UTC', 400),
    ('auth.password_min_length', 65, 400),
])
def test_validation_matrix(keep, app, mk_user, key, value, status):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    r = put(ad, key, value)
    assert r.status_code == status, r.json
    if status == 200:
        assert r.json['setting']['value'] == value and r.json['applied_within_sec'] >= 1
        assert setting(key) == value


def test_unknown_key_and_body(app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    assert put(ad, 'nope.key', 1).status_code == 404
    assert put(ad, 'log.retention_days%00', 1).status_code == 404                     # NUL · 이상한 글자 → SQL 전에 404
    assert put(ad, 'Log.Retention_Days', 1).status_code == 404
    assert ad.delete('/api/settings/log.retention_days%00/pending').status_code == 404
    assert ad.put('/api/settings/log.retention_days', json={}).status_code == 400


def test_password_pair_check(keep, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    assert put(ad, 'auth.password_max_length', 64).status_code == 200
    assert put(ad, 'auth.password_min_length', 64).status_code == 200
    assert put(ad, 'auth.password_max_length', 64).status_code == 200


def test_admin_only_and_audit(keep, db, app, mk_user):
    for role in ('ANALYST', 'VIEWER'):
        c, _ = as_role(app, mk_user, role)
        assert c.get('/api/settings').status_code == 403
        assert put(c, 'log.retention_days', 30).status_code == 403
    ad, admin = as_role(app, mk_user, 'ADMIN')
    old = setting('ui.alert_poll_sec')
    new = 31 if old != 31 else 32
    r = put(ad, 'ui.alert_poll_sec', new)
    assert r.status_code == 200 and r.json['setting']['updated_by'] == admin['login_id']
    a = db.execute("SELECT * FROM admin_audit_log WHERE target_table = 'system_setting' AND target_id = 'ui.alert_poll_sec' "
                   "ORDER BY audit_id DESC LIMIT 1").fetchone()
    assert a['before_value'] == {'value': old} and a['after_value'] == {'value': new} and a['user_id'] == admin['user_id']
    assert a['menu'] == '시스템 설정'


# ───────── 경보 정책 ─────────

def test_alert_policy_validation_and_roles(keep, app, mk_user):
    vw, _ = as_role(app, mk_user, 'VIEWER')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    g = vw.get('/api/settings/alert-policy')
    assert g.status_code == 200 and [p['severity'] for p in g.json['content']] == ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
    assert vw.get('/api/settings/thresholds').status_code == 200
    body = {'content': [{'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': 3, 'threshold_window_sec': 3600}]}
    assert vw.put('/api/settings/alert-policy', json=body).status_code == 403
    cmax = int(setting('alert.threshold_count_max'))
    for bad in ([{'severity': 'MEDIUM', 'alert_mode': 'SOMETIMES'}],
                [{'severity': 'NOPE', 'alert_mode': 'NONE'}],
                [{'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': 3}],
                [{'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': 0, 'threshold_window_sec': 3600}],
                [{'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': cmax + 1, 'threshold_window_sec': 3600}],
                [{'severity': 'MEDIUM', 'alert_mode': 'THRESHOLD', 'threshold_count': 3, 'threshold_window_sec': 59}],
                [{'severity': 'LOW', 'alert_mode': 'NONE'}, {'severity': 'LOW', 'alert_mode': 'NONE'}], []):
        assert ad.put('/api/settings/alert-policy', json={'content': bad}).status_code == 400, bad
    r = ad.put('/api/settings/alert-policy', json=body)
    assert r.status_code == 200
    med = next(p for p in r.json['content'] if p['severity'] == 'MEDIUM')
    assert (med['alert_mode'], med['threshold_count'], med['threshold_window_sec']) == ('THRESHOLD', 3, 3600)
    assert med['updated_by'] and med['updated_at']
    r = ad.put('/api/settings/alert-policy', json={'content': [{'severity': 'MEDIUM', 'alert_mode': 'IMMEDIATE',
                                                                  'threshold_count': 9, 'threshold_window_sec': 99}]})
    med = next(p for p in r.json['content'] if p['severity'] == 'MEDIUM')
    assert med['threshold_count'] is None and med['threshold_window_sec'] is None   # THRESHOLD 가 아니면 비움


def test_alert_policy_applies_to_new_threats(keep, env, db, cfg, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    tgt = mk_target(db, active=False)
    rid = mk_rule(db, method='CONDITION', severity='HIGH')
    ev(db, tgt, source_ip='198.18.251.1')
    assert detect.run_once(cfg)['created'] == 1
    first = threats_of(db, rid)[0]
    assert alert_of(db, first['threat_id']) is not None
    assert ad.put('/api/settings/alert-policy', json={'content': [{'severity': 'HIGH', 'alert_mode': 'NONE'}]}).status_code == 200
    ev(db, tgt, source_ip='198.18.251.2')
    assert detect.run_once(cfg)['created'] == 1
    second = threats_of(db, rid)[1]
    assert alert_of(db, second['threat_id']) is None and alert_of(db, first['threat_id']) is not None


# ───────── 화면 설정 ─────────

def test_preferences_validation_isolation_and_no_lost_update(app, mk_user):
    vw, _ = as_role(app, mk_user, 'VIEWER')
    an, _ = as_role(app, mk_user, 'ANALYST')
    d = vw.get('/api/settings/preferences').json
    assert d == {'theme': 'system', 'list_columns': {k: True for k in sysconfig.LIST_COLUMN_KEYS},
                 'list_column_keys': list(sysconfig.LIST_COLUMN_KEYS)}
    r = vw.put('/api/settings/preferences', json={'theme': 'dark'})
    assert r.status_code == 200 and r.json['theme'] == 'dark' and all(r.json['list_columns'].values())
    r = vw.put('/api/settings/preferences', json={'list_columns': {'user_account': False}})
    assert r.json['theme'] == 'dark' and r.json['list_columns']['user_account'] is False and r.json['list_columns']['source_ip']
    for bad in ({'theme': 'DARK'}, {'theme': 'blue'}, {'theme': ['dark']}, {'list_columns': {'raw': True}},
                {'list_columns': {'source_ip': 'no'}}, {'list_columns': ['source_ip']}, {'dashboard_period': '7d'}, {}):
        assert vw.put('/api/settings/preferences', json=bad).status_code == 400, bad
    # 대시보드 설정과 같은 행 · 다른 칸: 서로 덮어쓰지 않는다
    assert vw.put('/api/dashboard/preferences', json={'period': '7d', 'widgets': {'top_ips': False}}).status_code == 200
    s = vw.get('/api/settings/preferences').json
    assert s['theme'] == 'dark' and s['list_columns']['user_account'] is False
    vw.put('/api/settings/preferences', json={'theme': 'light'})
    dp = vw.get('/api/dashboard/preferences').json
    assert dp['period'] == '7d' and dp['widgets']['top_ips'] is False
    assert an.get('/api/settings/preferences').json['theme'] == 'system'          # 다른 사용자는 기본값
    assert app.test_client().get('/api/settings/preferences').status_code == 401


# ───────── 보관 기간 정리 ─────────

def _months_ago(n):
    t = now_utc().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    for _ in range(n):
        t = (t - timedelta(days=1)).replace(day=1)
    return t


# create_month_partition 은 지금 ±24개월만 → 20개월 전 달 (siren_test 에는 없는 달)
OLD_MONTH = _months_ago(20)
NEXT_MONTH = (OLD_MONTH + timedelta(days=32)).replace(day=1)
OLD_NAMES = tuple(f'{p}_{OLD_MONTH:%Y_%m}' for p in ('raw_log', 'normalized_event', 'parse_result'))


def purge_now():
    """cutoff(now − 보관 기간) 이 OLD_MONTH 다음 달 1일이 되는 시각 → OLD_MONTH 파티션만 대상"""
    return NEXT_MONTH + timedelta(days=max(int(setting('log.retention_days')), retention.MIN_RETENTION_DAYS))


@pytest.fixture
def old_partitions(db):
    """siren_test 에 20개월 전 달(OLD_MONTH) 파티션 3개를 만들고 행을 넣는다."""
    for parent in ('raw_log', 'normalized_event', 'parse_result'):
        db.execute('SELECT create_month_partition(%s, %s)', (parent, OLD_MONTH.date()))
    t = mk_target(db, active=False)
    at = OLD_MONTH + timedelta(days=14)
    raw = mk_raw(db, t, 'old ' + uid(), received_at=at)
    mk_event(db, t, raw, event_time=at)
    db.execute("INSERT INTO parse_result (created_at, raw_log_id, raw_received_at, status, attempt_no) "
               "VALUES (%s, %s, %s, 'SUCCESS', 1)", (at, raw[0], raw[1]))
    db.execute("INSERT INTO stat_hour_state (bucket_hour, aggregated_at) VALUES (%s, now()) ON CONFLICT DO NOTHING", (at,))
    db.execute("INSERT INTO stat_raw_hourly (bucket_hour, target_id, raw_log_count) VALUES (%s, %s, 1) "
               "ON CONFLICT DO NOTHING", (at, t['target_id']))
    return at


def protected_counts(db):
    return {t: db.execute(f'SELECT count(*) AS n FROM {t}').fetchone()['n']
            for t in ('threat_event', 'alert', 'admin_audit_log', 'login_history', 'threat_event_link')}


def test_purge_dry_run_then_drop(keep, db, app, old_partitions):
    now = purge_now()
    before = protected_counts(db)
    c = connect(app.config)
    try:
        dry = retention.run(c, dry_run=True, now=now)
        names = {p['partition'] for p in dry['partitions']}
        assert set(OLD_NAMES) <= names
        assert all(p['rows'] >= 1 for p in dry['partitions'] if p['partition'] in OLD_NAMES)
        assert dry['stat_rows']['stat_hour_state'] >= 1 and dry['stat_rows']['stat_raw_hourly'] >= 1
        assert db.execute('SELECT to_regclass(%s) IS NOT NULL AS b', (OLD_NAMES[0],)).fetchone()['b']   # dry-run 은 그대로
        real = retention.run(c, now=now)
    finally:
        c.close()
    assert real['complete'] is True and real['skipped_partitions'] == []
    for name in OLD_NAMES:
        assert db.execute('SELECT to_regclass(%s) IS NULL AS b', (name,)).fetchone()['b'], name
    assert db.execute("SELECT to_regclass('raw_log_2026_11') IS NOT NULL AS b").fetchone()['b']   # 최근 파티션은 남는다
    assert db.execute('SELECT count(*) AS n FROM stat_hour_state WHERE bucket_hour < %s',
                      (NEXT_MONTH,)).fetchone()['n'] == 0
    after = protected_counts(db)
    assert {k: v for k, v in after.items() if k != 'admin_audit_log'} == {k: v for k, v in before.items() if k != 'admin_audit_log'}
    assert after['admin_audit_log'] == before['admin_audit_log'] + 1                  # 정리 감사 1건 (작업자 = 시스템)
    a = db.execute("SELECT * FROM admin_audit_log WHERE action = 'PURGE' ORDER BY audit_id DESC LIMIT 1").fetchone()
    assert a['user_id'] is None and OLD_NAMES[0] in str(a['after_value'])
    assert len(real['partitions']) >= 3


def test_purge_cli_dry_run(app):
    r = app.test_cli_runner().invoke(args=['purge', '--dry-run'])
    assert r.exit_code == 0 and '"dry_run": true' in r.output


def test_retention_minimum_enforced(keep, db):
    db.execute("UPDATE system_setting SET setting_value = '1' WHERE setting_key = 'log.retention_days'")  # 직접 넣은 값
    settings.clear_cache()
    c = connect(run.app.config)
    try:
        now = now_utc()
        assert now - retention.cutoff(c, now) == timedelta(days=retention.MIN_RETENTION_DAYS)
    finally:
        c.close()


@pytest.fixture
def purge_marks(db):
    db.execute("DELETE FROM parse_cursor WHERE name = ANY(%s)", ([retention.DONE, retention.TRY],))
    yield
    db.execute("DELETE FROM parse_cursor WHERE name = ANY(%s)", ([retention.DONE, retention.TRY],))


def test_purge_due_completed_retry_and_attempts(keep, db, purge_marks, override):
    override('log.purge_time', '00:00')            # 지금이 언제든 실행 시각이 지난 상태
    override('log.purge_retry_min', 10)
    override('log.purge_max_attempts', 2)
    c = connect(run.app.config)
    try:
        now = now_utc()
        day = int(now.astimezone(KST).strftime('%Y%m%d'))
        assert retention._due(c, now) is True
        db.execute("INSERT INTO parse_cursor (name, last_id, updated_at) VALUES (%s, %s, now())", (retention.TRY, day * 100 + 1))
        assert retention._due(c, now) is False                  # 덜 끝났어도 다시 시도 간격(10분) 안
        db.execute("UPDATE parse_cursor SET updated_at = now() - interval '11 minutes' WHERE name = %s", (retention.TRY,))
        assert retention._due(c, now_utc()) is True             # 간격이 지나면 다시
        db.execute("UPDATE parse_cursor SET last_id = %s WHERE name = %s", (day * 100 + 2, retention.TRY))
        assert retention._due(c, now_utc()) is False            # 하루 최대 시도 횟수
        db.execute("UPDATE parse_cursor SET last_id = %s WHERE name = %s", (day * 100 + 1, retention.TRY))
        db.execute("INSERT INTO parse_cursor (name, last_id) VALUES (%s, %s)", (retention.DONE, day))
        assert retention._due(c, now_utc()) is False            # 다 끝낸 날
    finally:
        c.rollback()
        c.close()


def test_cutoff_guard_in_db(db):
    import psycopg
    c = connect(run.app.config)
    try:
        for fn, args in (('purge_targets', '(%s)'), ('purge_drop_partition', "('raw_log_2026_11', %s)"),
                         ('purge_default_batch', "('raw_log', %s, 10)")):
            with pytest.raises(psycopg.errors.RaiseException):
                c.execute(f'SELECT * FROM {fn}{args}', (now_utc() - timedelta(days=1),))
            c.rollback()
        with pytest.raises(psycopg.errors.RaiseException):
            c.execute('SELECT create_month_partition(%s, %s)', ('raw_log', _months_ago(30).date()))
        c.rollback()
        with pytest.raises(psycopg.errors.RaiseException):
            c.execute('SELECT create_month_partition(%s, %s)', ('alert', _months_ago(1).date()))
        c.rollback()
    finally:
        c.close()


def test_purge_lock_timeout_skips_and_retries(keep, db, app, old_partitions, override):
    """다른 연결이 raw_log 를 잡고 있으면 그 파티션만 lock_timeout 으로 건너뛰고 나머지는 지운다. 다음 실행에서 마저."""
    override('log.purge_lock_timeout_ms', 200)
    holder = connect(app.config)
    c = connect(app.config)
    try:
        holder.execute('LOCK TABLE raw_log IN ACCESS SHARE MODE')
        first = retention.run(c, now=purge_now())
        assert first['complete'] is False
        assert OLD_NAMES[0] in {p['partition'] for p in first['skipped_partitions']}
        assert {p['partition'] for p in first['partitions']} >= set(OLD_NAMES[1:])   # 다른 파티션은 각자 트랜잭션으로 지워짐
        assert db.execute('SELECT to_regclass(%s) IS NOT NULL AS b', (OLD_NAMES[0],)).fetchone()['b']
        holder.rollback()
        second = retention.run(c, now=purge_now())
        assert second['complete'] is True and OLD_NAMES[0] in {p['partition'] for p in second['partitions']}
    finally:
        holder.close()
        c.close()


# ───────── 상태 · 저장 공간 · 이력 ─────────

@pytest.fixture
def services_rows(db):
    stale = int(setting('system.heartbeat_stale_sec'))
    rows = [('ZT_FRESH', 'UP', 1), ('ZT_OLD', 'UP', stale + 5), ('ZT_DOWN', 'DOWN', 1)]
    for code, st, age in rows:
        db.execute("INSERT INTO service_status (service_code, name, status, last_heartbeat_at) "
                   "VALUES (%s, %s, %s, now() - make_interval(secs => %s))", (code, code, st, age))
    yield
    db.execute("DELETE FROM service_status WHERE service_code LIKE 'ZT_%%'")


def test_status_staleness(services_rows, app, mk_user):
    vw, _ = as_role(app, mk_user, 'VIEWER')
    r = vw.get('/api/system/status').json
    s = {x['service_code']: x for x in r['services']}
    assert s['ZT_FRESH']['healthy'] is True and s['ZT_FRESH']['stale'] is False
    assert s['ZT_OLD']['healthy'] is False and s['ZT_OLD']['stale'] is True
    assert s['ZT_DOWN']['healthy'] is False and s['ZT_DOWN']['stale'] is False
    assert s['WEB']['healthy'] is True and r['version'] == open(run.os.path.join(run.os.path.dirname(run.__file__),
                                                                                  'VERSION')).read().strip()


def test_storage_admin_only(app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert an.get('/api/system/storage').status_code == 403
    ad, _ = as_role(app, mk_user, 'ADMIN')
    d = ad.get('/api/system/storage').json
    assert d['database_bytes'] > 0 and len(d['tables']) <= int(setting('system.storage_top_limit'))
    assert d['disk'] is None or d['disk']['total'] >= d['disk']['used']
    assert any(t['name'] == 'raw_log' for t in d['tables']) or len(d['tables']) == int(setting('system.storage_top_limit'))


def test_audit_and_login_history(keep, app, mk_user):
    for role in ('ANALYST', 'VIEWER'):
        c, _ = as_role(app, mk_user, role)
        assert c.get(f'/api/system/audit-log?from={today()}&to={today()}').status_code == 403
        assert c.get(f'/api/system/login-history?from={today()}&to={today()}').status_code == 403
    ad, admin = as_role(app, mk_user, 'ADMIN')
    assert ad.get('/api/system/audit-log').status_code == 400                     # 기간 필수
    put(ad, 'ui.session_refresh_sec', 61 if setting('ui.session_refresh_sec') != 61 else 62)
    r = ad.get('/api/system/audit-log', query_string={'from': today(), 'to': today(), 'actor': admin['login_id'],
                                                      'menu': '시스템 설정'}).json
    assert r['total'] >= 1 and all(x['actor'] == admin['login_id'] and x['menu'] == '시스템 설정' for x in r['content'])
    item = r['content'][0]
    assert item['target'] == 'system_setting:ui.session_refresh_sec' and 'value' in item['after']
    assert ad.get(f"/api/system/audit-log?from={today()}&to={today()}&actor=nobody-{uid()}").json['total'] == 0
    h = ad.get(f"/api/system/login-history?from={today()}&to={today()}&login_id={admin['login_id']}&result=SUCCESS").json
    assert h['total'] >= 1 and all(x['login_id'] == admin['login_id'] and x['result'] == 'SUCCESS' for x in h['content'])
    assert set(h['content'][0]) == {'history_id', 'created_at', 'login_id', 'login_id_masked', 'result', 'fail_reason',
                                     'client_ip'}
    assert ad.get(f"/api/system/login-history?from={today()}&to={today()}&result=MAYBE").status_code == 400


def test_audit_value_masking_and_truncation():
    assert sysconfig._safe_value({'password': 'x', 'n': 1}, 100) == {'password': '***', 'n': 1}
    big = sysconfig._safe_value({'v': 'x' * 500}, 100)
    assert big['_truncated'] is True and len(big['preview']) == 100


# ───────── 보안점검 추가 ─────────

@pytest.mark.parametrize('key,value,other,other_value', [
    ('auth.session_idle_min', 61, 'auth.session_absolute_hours', 1),
    ('dashboard.refresh_min_sec', 40, 'dashboard.refresh_sec', 30),
    ('report.preview_max_concurrent', 3, 'report.max_concurrent', 2),
])
def test_cross_key_pairs(keep, db, app, mk_user, key, value, other, other_value):
    db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s', (jsonb(other_value), other))
    settings.clear_cache()
    ad, _ = as_role(app, mk_user, 'ADMIN')
    r = put(ad, key, value)
    assert r.status_code == 400 and other in r.json['error']


def test_status_message_admin_only(services_rows, db, app, mk_user):
    db.execute("UPDATE service_status SET message = 'connection to 10.0.0.5:5432 failed' WHERE service_code = 'ZT_DOWN'")
    vw, _ = as_role(app, mk_user, 'VIEWER')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    v = {x['service_code']: x for x in vw.get('/api/system/status').json['services']}
    a = {x['service_code']: x for x in ad.get('/api/system/status').json['services']}
    assert v['ZT_DOWN']['message'] is None and '10.0.0.5' in a['ZT_DOWN']['message']


def test_login_history_masks_unknown_failed_ids(db, app, mk_user):
    typed = 'Pw-' + uid()
    db.execute("INSERT INTO login_history (user_id, input_login_id, client_ip, result, fail_reason) "
               "VALUES (NULL, %s, '198.18.252.1', 'FAIL', 'NO_USER')", (typed,))
    ad, admin = as_role(app, mk_user, 'ADMIN')
    q = {'from': today(), 'to': today(), 'login_id': typed}
    row = ad.get('/api/system/login-history', query_string=q).json['content'][0]
    assert row['login_id'] == typed[:2] + '***' and row['login_id_masked'] is True and row['client_ip'] == '198.18.252.1'
    own = ad.get('/api/system/login-history', query_string={'from': today(), 'to': today(),
                                                             'login_id': admin['login_id']}).json['content'][0]
    assert own['login_id'] == admin['login_id'] and own['login_id_masked'] is False


def test_safe_value_lists_and_wider_keys():
    v = sysconfig._safe_value({'items': [{'api_key': 'k', 'n': 1}], 'Authorization': 'x', 'session_id': 's',
                               'private_key': 'p', 'cookie': 'c', 'ok': 2}, 1000)
    assert v == {'items': [{'api_key': '***', 'n': 1}], 'Authorization': '***', 'session_id': '***',
                 'private_key': '***', 'cookie': '***', 'ok': 2}


# ───────── Q6 a: 보관 기간 단축은 유예 뒤 적용 ─────────

def retention_days():
    return int(setting('log.retention_days'))


def pending_row(db, key='log.retention_days'):
    return db.execute('SELECT * FROM setting_pending_change WHERE setting_key = %s', (key,)).fetchone()


def last_audit(db, key='log.retention_days'):
    return db.execute("SELECT * FROM admin_audit_log WHERE target_table = 'system_setting' AND target_id = %s "
                      "ORDER BY audit_id DESC LIMIT 1", (key,)).fetchone()


def test_retention_increase_is_immediate(keep, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    cur = retention_days()
    r = put(ad, 'log.retention_days', cur + 1)
    assert r.status_code == 200 and r.json['setting']['value'] == cur + 1 and r.json['setting']['pending'] is None
    assert retention_days() == cur + 1 and pending_row(db) is None


def test_retention_decrease_is_delayed_and_purge_uses_effective(keep, db, app, mk_user):
    ad, admin = as_role(app, mk_user, 'ADMIN')
    cur = retention_days()
    r = put(ad, 'log.retention_days', cur - 1)
    delay = int(setting('log.retention_reduce_delay_days'))
    assert r.status_code == 202 and f'{delay}일 뒤' in r.json['message'] and '취소할 수 있습니다' in r.json['message']
    assert r.json['pending']['new_value'] == cur - 1 and r.json['pending']['requested_by'] == admin['login_id']
    assert r.json['setting']['value'] == cur and retention_days() == cur                    # 지금 값은 그대로
    item = next(x for x in ad.get('/api/settings').json['content'] if x['key'] == 'log.retention_days')
    assert item['pending']['new_value'] == cur - 1 and item['pending']['effective_at']
    a = last_audit(db)
    assert a['action'] == 'RETENTION_REDUCE' and a['user_id'] == admin['user_id']
    c = connect(run.app.config)
    try:
        now = now_utc()
        assert now - retention.cutoff(c, now) == timedelta(days=cur)                    # 정리는 지금(유효) 값으로
        db_now = c.execute('SELECT now() AS n').fetchone()['n']
        auto = retention.cutoff(c)                                                     # DB now() 기준 + 1분 여유
        assert auto == db_now - timedelta(days=cur) - retention.CUTOFF_MARGIN
        c.execute('SELECT * FROM purge_targets(%s)', (auto,)).fetchall()               # DB 검사와 맞는다
    finally:
        c.rollback()
        c.close()


def test_due_reduction_applied_with_audit(keep, db, app, mk_user):
    ad, admin = as_role(app, mk_user, 'ADMIN')
    cur = retention_days()
    assert put(ad, 'log.retention_days', cur - 2).status_code == 202
    c = connect(run.app.config)
    try:
        assert sysconfig.apply_due_changes(c) == 0                                       # 아직 예약 시각 전
        c.rollback()
        db.execute("UPDATE setting_pending_change SET effective_at = now() - interval '1 minute' "
                   "WHERE setting_key = 'log.retention_days'")
        assert sysconfig.apply_due_changes(c) == 1
        c.commit()
    finally:
        c.close()
    settings.clear_cache()
    assert retention_days() == cur - 2 and pending_row(db) is None
    a = last_audit(db)
    assert a['action'] == 'UPDATE' and a['user_id'] == admin['user_id'] and '보관 기간 단축 적용 (예약' in a['summary']
    assert a['before_value'] == {'value': cur} and a['after_value'] == {'value': cur - 2}


def test_cancel_replace_and_increase_cancels(keep, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    other, _ = as_role(app, mk_user, 'ADMIN')
    cur = retention_days()
    assert put(ad, 'log.retention_days', cur - 1).status_code == 202
    r = put(ad, 'log.retention_days', cur - 3)                                          # 새 단축이 예약을 바꾼다
    assert r.status_code == 202 and pending_row(db)['new_value'] == cur - 3 and '교체' in last_audit(db)['summary']
    for role in ('ANALYST', 'VIEWER'):
        c, _ = as_role(app, mk_user, role)
        assert c.delete('/api/settings/log.retention_days/pending').status_code == 403
    d = other.delete('/api/settings/log.retention_days/pending')                         # 본문 없는 DELETE, 다른 ADMIN 도 취소
    assert d.status_code == 200 and d.json['setting']['pending'] is None and pending_row(db) is None
    assert last_audit(db)['action'] == 'CANCEL' and retention_days() == cur
    assert other.delete('/api/settings/log.retention_days/pending').status_code == 404
    assert put(ad, 'log.retention_days', cur - 1).status_code == 202
    r = put(ad, 'log.retention_days', cur + 1)                                           # 늘리면 예약 취소 + 바로 적용
    assert r.status_code == 200 and pending_row(db) is None and retention_days() == cur + 1


def test_delay_key_itself_is_delayed(keep, db, app, mk_user):
    ad, _ = as_role(app, mk_user, 'ADMIN')
    cur = int(setting('log.retention_reduce_delay_days'))
    if cur <= 1:
        pytest.skip('유예 기간이 이미 최소값')
    assert put(ad, 'log.retention_reduce_delay_days', cur - 1).status_code == 202
    assert int(setting('log.retention_reduce_delay_days')) == cur
    assert put(ad, 'log.retention_reduce_delay_days', 0).status_code == 400            # 최소 1일


def test_self_alert_event_and_rule_seeded(db):
    from parser.selfwatch import events_for
    et = db.execute("SELECT * FROM event_type WHERE event_type_code = 'siren_retention_reduce'").fetchone()
    assert et is not None and et['default_severity'] == 'HIGH'
    rule = db.execute("SELECT * FROM detection_rule WHERE event_type_code = 'siren_retention_reduce' AND deleted_at IS NULL").fetchone()
    assert rule is not None and rule['is_active'] and rule['detect_method'] == 'CONDITION' and rule['severity'] == 'HIGH'
    row = {'login_id': 'admin', 'ip': '192.0.2.1', 'role': 'ADMIN', 'action': 'RETENTION_REDUCE', 'menu': '시스템 설정',
           'target_table': 'system_setting', 'target_id': 'log.retention_days', 'summary': 's'}
    assert events_for('admin_audit_log', row)[0][0] == 'retention_reduce'
    assert events_for('admin_audit_log', row | {'action': 'UPDATE'})[0][0] == 'admin_action'


def test_int_seed_normalized_and_in_range(db):
    rows = db.execute("SELECT setting_key, setting_value, min_value, max_value FROM system_setting "
                      "WHERE value_type = 'int' AND jsonb_typeof(setting_value) = 'number'").fetchall()
    for r in rows:
        assert isinstance(r['setting_value'], int), r['setting_key']
        assert r['min_value'] is None or r['setting_value'] >= r['min_value'], r['setting_key']
        assert r['max_value'] is None or r['setting_value'] <= r['max_value'], r['setting_key']


def test_session_refresh_shorter_than_idle(keep, db, app, mk_user):
    db.execute("UPDATE system_setting SET setting_value = '5' WHERE setting_key = 'auth.session_idle_min'")
    settings.clear_cache()
    ad, _ = as_role(app, mk_user, 'ADMIN')
    r = put(ad, 'ui.session_refresh_sec', 300)                                            # 5분 = 300초 → 같으면 거절
    assert r.status_code == 400 and 'auth.session_idle_min' in r.json['error']
    assert put(ad, 'ui.session_refresh_sec', 299).status_code == 200

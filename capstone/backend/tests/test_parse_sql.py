"""08 SQL: DDL · 시드 · ensure_partitions(parse_result)."""
from datetime import timedelta

import psycopg
import pytest

from conftest import mk_target, setting
from logsupport import mk_raw, mk_result


def test_ddl_objects(db):
    idx = {r['indexname'] for r in db.execute(
        "SELECT indexname FROM pg_indexes WHERE indexname IN ('ix_parse_result_raw','ix_parse_result_fail')")}
    assert idx == {'ix_parse_result_raw', 'ix_parse_result_fail'}
    assert db.execute("SELECT count(*) AS n FROM pg_indexes WHERE tablename LIKE 'normalized_event%%' "
                      "AND indexname LIKE '%%raw%%'").fetchone()['n'] >= 1
    assert db.execute("SELECT to_regclass('parse_result_default') AS r").fetchone()['r'] is not None
    kind = db.execute("SELECT partstrat FROM pg_partitioned_table WHERE partrelid = 'parse_result'::regclass").fetchone()
    assert kind['partstrat'] == 'r'


def test_seed_rules_and_event_types(db):
    n = db.execute('SELECT count(*) AS n, count(*) FILTER (WHERE is_active) AS a FROM parse_rule').fetchone()
    assert n['n'] >= 20
    assert db.execute("SELECT count(*) AS n FROM parse_rule WHERE name = 'Syslog 기본 (헤더만)' AND priority = 32000"
                      ).fetchone()['n'] == 1
    types = {r['event_type_code'] for r in db.execute('SELECT event_type_code FROM event_type')}
    assert {'ssh_invalid_user', 'pam_auth_failure', 'fw_blocked', 'syslog_generic', 'siren_login_success',
            'siren_login_failed', 'siren_account_locked', 'siren_logout', 'siren_admin_action'} <= types
    # 모든 규칙의 이벤트 유형이 존재 (siren 규칙은 NULL = 원문에서 추출)
    assert db.execute('SELECT count(*) AS n FROM parse_rule r WHERE event_type_code IS NOT NULL AND NOT EXISTS '
                      '(SELECT 1 FROM event_type e WHERE e.event_type_code = r.event_type_code)').fetchone()['n'] == 0


@pytest.mark.parametrize('key', ['parse.default_timezone', 'parse.clock_skew_warn_sec', 'parse.rule_refresh_sec',
                                 'parse.heartbeat_sec', 'parse.heartbeat_stale_sec', 'parse.retry_max_rows',
                                 'ui.raw_search_max_days'])
def test_settings_seeded(key):
    assert setting(key) is not None


def test_siem_login_failed_detection_rule_seeded(db):
    r = db.execute("SELECT event_type_code, threshold_count, time_window_sec FROM detection_rule "
                   "WHERE name='SIEM 로그인 반복 실패' AND deleted_at IS NULL").fetchone()
    assert r and r['event_type_code'] == 'siren_login_failed'


def test_ensure_partitions_includes_parse_result(db):
    t = mk_target(db)
    cur = db.execute("SELECT date_trunc('month', now() AT TIME ZONE 'UTC')::date AS m").fetchone()['m']
    month = None
    for n in range(1, 80):
        y, mo = cur.year + (cur.month - 1 + n) // 12, (cur.month - 1 + n) % 12 + 1
        m = cur.replace(year=y, month=mo, day=1)
        if db.execute('SELECT to_regclass(%s) AS r', (f'parse_result_{m:%Y_%m}',)).fetchone()['r'] is None:
            month, ahead = m, n
            break
    assert month, '파티션이 없는 달을 찾지 못함'
    raw = mk_raw(db, t, 'p-part')
    pid = db.execute(
        "INSERT INTO parse_result (created_at, raw_log_id, raw_received_at, status, attempt_no) "
        "VALUES (%s, %s, %s, 'SUCCESS', 1) RETURNING parse_result_id", (f'{month:%Y-%m}-15 12:00:00+00', raw[0], raw[1])
    ).fetchone()['parse_result_id']
    try:
        assert db.execute('SELECT count(*) AS n FROM parse_result_default WHERE parse_result_id=%s', (pid,)).fetchone()['n'] == 1
        try:
            db.execute('SELECT ensure_partitions(%s)', (ahead,))
        except (psycopg.errors.InsufficientPrivilege, psycopg.errors.OperationalError) as e:
            pytest.skip(f'siren_app 은 소유자가 아니라 ensure_partitions 실행 불가: {e}')
        assert db.execute('SELECT to_regclass(%s) AS r', (f'parse_result_{month:%Y_%m}',)).fetchone()['r'] is not None
        assert db.execute('SELECT count(*) AS n FROM parse_result_default WHERE parse_result_id=%s', (pid,)).fetchone()['n'] == 0
        assert db.execute('SELECT count(*) AS n FROM parse_result WHERE parse_result_id=%s', (pid,)).fetchone()['n'] == 1
    finally:
        db.execute('DELETE FROM parse_result WHERE parse_result_id=%s', (pid,))
        db.execute('DELETE FROM raw_log WHERE raw_log_id=%s AND received_at=%s', raw)

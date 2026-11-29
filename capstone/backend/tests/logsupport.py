"""영역 3 테스트 공용 도우미."""
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import run
from collector.framing import dedup_hash
from conftest import setting
from database.db import connect
from parser import engine

UTC = timezone.utc
# 고정 수집 시각 (KST 2026-11-29 22:00:10). 헤더 시각이 22:00:05 이면 시각 차 -5초
RECEIVED = datetime(2026, 11, 29, 13, 0, 10, tzinfo=UTC)
KST = ZoneInfo('Asia/Seoul')

RULE_SQL = """
    SELECT parse_rule_id, name, category, program_pattern, match_pattern, extract_pattern, field_mapping, event_type_code, time_format
      FROM parse_rule WHERE is_active ORDER BY priority, parse_rule_id
"""


def load_rules():
    c = connect(run.app.config)
    try:
        rows = c.execute(RULE_SQL).fetchall()
        types = {r['event_type_code']: r['log_type_code']
                 for r in c.execute('SELECT event_type_code, log_type_code FROM event_type')}
    finally:
        c.close()
    rules, errors = engine.compile_rules(rows)
    return rules, errors, types


def tz():
    return ZoneInfo(setting('parse.default_timezone'))


def skew_warn():
    return int(setting('parse.clock_skew_warn_sec'))


def iso_z(t):
    return t.astimezone(UTC).isoformat().replace('+00:00', 'Z')


def mk_raw(db, target, message, status='PENDING', received_at=None, log_type=None, job_id=None, sender_ip='target'):
    """raw_log 한 건 -> (raw_log_id, received_at)"""
    received_at = received_at or datetime.now(UTC)
    row = db.execute(
        """
        INSERT INTO raw_log (received_at, target_id, job_id, log_type_code, sender_ip, raw_message, dedup_hash, parse_status)
        VALUES (%s, %s, %s, %s, %s::inet, %s, %s, %s) RETURNING raw_log_id, received_at
        """, (received_at, target['target_id'], job_id, log_type or target['log_type_code'],
              target['ip'] if sender_ip == 'target' else sender_ip, message,
              dedup_hash(message + uuid.uuid4().hex), status)).fetchone()
    return row['raw_log_id'], row['received_at']


def mk_result(db, raw, status, reason=None, attempt=1, rule_id=None, age_sec=0):
    rid, at = raw
    return db.execute(
        """
        INSERT INTO parse_result (created_at, raw_log_id, raw_received_at, parse_rule_id, status, fail_reason, attempt_no)
        VALUES (now() - make_interval(secs => %s), %s, %s, %s, %s, %s, %s) RETURNING parse_result_id
        """, (age_sec, rid, at, rule_id, status, reason, attempt)).fetchone()['parse_result_id']


def mk_event(db, target, raw, event_type='ssh_auth_failed', log_type='AUTH', event_time=None, **kw):
    rid, at = raw
    return db.execute(
        """
        INSERT INTO normalized_event (event_time, raw_log_id, raw_received_at, target_id, log_type_code, event_type_code,
                                      source_ip, dest_ip, dest_port, user_account, host_name, severity, extra, normalized_json)
        VALUES (%s, %s, %s, %s, %s, %s, %s::inet, %s::inet, %s, %s, %s, %s, '{}'::jsonb, '{}'::jsonb)
        RETURNING event_id, event_time
        """, (event_time or datetime.now(UTC), rid, at, target['target_id'], log_type, event_type,
              kw.get('source_ip'), kw.get('dest_ip'), kw.get('dest_port'), kw.get('user_account'),
              kw.get('host_name'), kw.get('severity'))).fetchone()


def window(minutes_before=60, minutes_after=60):
    now = datetime.now(UTC)
    return {'from': iso_z(now - timedelta(minutes=minutes_before)), 'to': iso_z(now + timedelta(minutes=minutes_after))}


def mk_upload_job(db, target):
    return db.execute(
        "INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, status) "
        "VALUES (%s, 'FILE_UPLOAD', 'MANUAL', now(), 'SUCCESS') RETURNING job_id", (target['target_id'],)).fetchone()['job_id']


def hdr_now():
    """현재 시각의 RFC3164 헤더 시각 (KST)"""
    return datetime.now(KST).strftime('%b %e %H:%M:%S')

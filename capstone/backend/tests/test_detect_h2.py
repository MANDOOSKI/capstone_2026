"""H2 회귀: 원문 시각을 미래로 위조한 위협이 있어도 정상 이벤트의 새 위협이 억제되지 않는다 (services.threats.detected_since)."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from conftest import mk_target
from database.db import connect
from services import threats


@pytest.fixture
def rule_id(db):
    return db.execute("SELECT rule_id FROM detection_rule WHERE name='SIEM 로그인 반복 실패' AND deleted_at IS NULL "
                      "ORDER BY rule_id LIMIT 1").fetchone()['rule_id']


def mk_threat(db, rule_id, key, last, first=None):
    return db.execute(
        """
        INSERT INTO threat_event (threat_no, rule_id, rule_version, detected_at, first_event_time, last_event_time,
                                  group_key, log_type_code, severity, original_severity, evidence)
        VALUES (%s, %s, 1, now(), %s, %s, %s, 'AUTH', 'LOW', 'LOW', '{}'::jsonb) RETURNING threat_id
        """, ('T-' + uuid.uuid4().hex[:20], rule_id, first or last, last, key)).fetchone()['threat_id']


def test_future_last_event_time_does_not_suppress_new_events(db, rule_id, cfg):
    key = 'k-' + uuid.uuid4().hex[:8]
    now = datetime.now(timezone.utc)
    mk_threat(db, rule_id, key, now + timedelta(days=365 * 70))         # 2099 년 위조 위협
    c = connect(cfg)
    try:
        assert threats.detected_since(c, rule_id, key, now - timedelta(hours=1)) is True      # 과거 이벤트는 이미 덮임
        assert threats.detected_since(c, rule_id, key, now + timedelta(hours=1)) is False     # 이후 정상 이벤트는 새 위협 가능
        assert threats.detected_since(c, rule_id, key, now + timedelta(days=30)) is False
    finally:
        c.close()


def test_normal_threat_still_suppresses_covered_events(db, rule_id, cfg):
    key = 'k-' + uuid.uuid4().hex[:8]
    now = datetime.now(timezone.utc)
    mk_threat(db, rule_id, key, now - timedelta(minutes=10))
    c = connect(cfg)
    try:
        assert threats.detected_since(c, rule_id, key, now - timedelta(minutes=30)) is True
        assert threats.detected_since(c, rule_id, key, now - timedelta(minutes=5)) is False
        assert threats.detected_since(c, rule_id, 'other-' + key, now - timedelta(minutes=30)) is False
        assert threats.detected_since(c, rule_id + 10 ** 6, key, now - timedelta(minutes=30)) is False
    finally:
        c.close()


def test_null_group_key(db, rule_id, cfg):
    now = datetime.now(timezone.utc)
    tid = mk_threat(db, rule_id, None, now + timedelta(days=3650))
    c = connect(cfg)
    try:
        assert threats.detected_since(c, rule_id, None, now - timedelta(hours=1)) is True
        assert threats.detected_since(c, rule_id, None, now + timedelta(hours=1)) is False
    finally:
        c.close()
        db.execute('UPDATE threat_event SET group_key = %s WHERE threat_id=%s', ('done-' + uuid.uuid4().hex[:6], tid))   # 다른 테스트 영향 제거

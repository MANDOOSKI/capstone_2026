"""영역 5 테스트 공용 도우미: 탐지 엔진을 siren_test 에서 다른 데이터와 섞이지 않게 돌린다."""
import uuid
from datetime import timezone

import pytest

from database.db import jsonb
from logsupport import mk_event, mk_raw

UTC = timezone.utc
PREFIX = 'zt-'   # 테스트 규칙 이름 접두어


def uid():
    return uuid.uuid4().hex[:8]


@pytest.fixture
def cur(db):
    """탐지 커서를 현재 최대 이벤트 ID 로 옮기고, 끝나면 이 테스트가 만든 위협 · 경보 · 규칙을 지운다."""
    base = db.execute('SELECT coalesce(max(threat_id), 0) AS m FROM threat_event').fetchone()['m']

    def to_max():
        m = db.execute('SELECT coalesce(max(event_id), 0) AS m FROM normalized_event').fetchone()['m']
        db.execute("INSERT INTO parse_cursor (name, last_id) VALUES ('detector', %s) "
                   "ON CONFLICT (name) DO UPDATE SET last_id = EXCLUDED.last_id", (m,))
    to_max()
    yield
    db.execute('DELETE FROM alert_history WHERE alert_id IN (SELECT alert_id FROM alert WHERE threat_id > %s)', (base,))
    db.execute('DELETE FROM alert WHERE threat_id > %s', (base,))
    db.execute('DELETE FROM threat_event_link WHERE threat_id > %s', (base,))
    db.execute('DELETE FROM threat_event WHERE threat_id > %s', (base,))
    db.execute('DELETE FROM detection_rule WHERE name LIKE %s', (PREFIX + '%',))
    to_max()


@pytest.fixture
def env(db, cur):
    """cur + 기존 활성 규칙을 모두 끈다 (끝나면 복원). 테스트 규칙만 동작."""
    ids = [r['rule_id'] for r in db.execute('SELECT rule_id FROM detection_rule WHERE is_active').fetchall()]
    db.execute('UPDATE detection_rule SET is_active = false WHERE rule_id = ANY(%s)', (ids,))
    yield
    db.execute('UPDATE detection_rule SET is_active = true WHERE rule_id = ANY(%s)', (ids,))


@pytest.fixture
def override(db):
    """system_setting 값을 잠시 바꾼다 (행이 없으면 만들고, 끝나면 되돌리거나 지운다)."""
    from services import settings
    saved = []

    def _set(key, value):
        row = db.execute('SELECT setting_value FROM system_setting WHERE setting_key = %s', (key,)).fetchone()
        saved.append((key, row))
        db.execute("INSERT INTO system_setting (setting_key, setting_value, description) VALUES (%s, %s, 'test') "
                   "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value", (key, jsonb(value)))
        settings.clear_cache()
    yield _set
    for key, row in reversed(saved):
        if row is None:
            db.execute('DELETE FROM system_setting WHERE setting_key = %s', (key,))
        else:
            db.execute('UPDATE system_setting SET setting_value = %s WHERE setting_key = %s',
                       (jsonb(row['setting_value']), key))
    settings.clear_cache()


def mk_rule(db, method='THRESHOLD', event_type='ssh_auth_failed', group_by='SOURCE_IP', window=300, count=3,
            suppress=0, conditions=(), severity='HIGH', **kw):
    return db.execute(
        """
        INSERT INTO detection_rule (name, detect_method, log_type_code, event_type_code, condition_expr, group_by,
                                    time_window_sec, threshold_count, severity, suppress_sec, exceptions, is_active, version)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, '{}'::jsonb, true, 1) RETURNING rule_id
        """, (PREFIX + uid(), method, kw.get('log_type'), event_type, jsonb({'all': list(conditions)}), group_by,
              window if method == 'THRESHOLD' else None, count if method == 'THRESHOLD' else None,
              severity, suppress)).fetchone()['rule_id']


def ev(db, target, event_type='ssh_auth_failed', age=60, extra=None, message=None, event_time=None, **kw):
    """정규화 이벤트 1건. age = 만든 지 몇 초 지났는지(커서 지연 판정용)."""
    raw = mk_raw(db, target, message or 'msg ' + uid())
    e = mk_event(db, target, raw, event_type=event_type, event_time=event_time, **kw)
    db.execute('UPDATE normalized_event SET created_at = now() - make_interval(secs => %s), extra = %s '
               'WHERE event_id = %s', (age, jsonb(extra or {}), e['event_id']))
    return e['event_id']


def threats_of(db, rule_id):
    return db.execute('SELECT * FROM threat_event WHERE rule_id = %s ORDER BY threat_id', (rule_id,)).fetchall()


def alert_of(db, threat_id):
    return db.execute('SELECT * FROM alert WHERE threat_id = %s', (threat_id,)).fetchone()

"""파싱 규칙 관리 API: 등록 · 수정 · 사용/중지 · 시험 · 이벤트 유형 추가 · 권한 · 보호 규칙 · 시드 비덮어쓰기."""
from pathlib import Path

import pytest

from conftest import do_login
from database.db import connect

P = 'zt-pr-'
SQL15 = (Path(__file__).resolve().parent.parent / 'database' / '15_suricata.sql').read_text(encoding='utf-8')
HDR = '<134>Dec 14 10:00:05 proxy ztproxy[12]: '


def body(**kw):
    b = {'name': P + 'squid', 'category': 'WEB_PROXY', 'log_type_code': 'WEB', 'event_type_code': 'http_403',
         'priority': 500, 'program_pattern': 'ztproxy', 'match_pattern': r'^DENIED ',
         'extract_pattern': r'^DENIED (?P<src_ip>[0-9.]{7,15}) (?P<url>\S{1,200})$',
         'field_mapping': {'src_ip': 'source_ip'}, 'time_format': None}
    return b | kw


@pytest.fixture
def admin(app, mk_user):
    u = mk_user('ADMIN')
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    yield c
    conn = connect(app.config)
    conn.execute("DELETE FROM parse_rule WHERE name LIKE %s", (P + '%',))
    conn.execute("DELETE FROM event_type WHERE event_type_code LIKE 'zt_pr_%'")
    conn.commit()
    conn.close()


def test_create_test_update_toggle(admin, db):
    r = admin.post('/api/logs/rules', json=body())
    assert r.status_code == 201, r.json
    rid = r.json['parse_rule_id']
    assert r.json['is_custom'] is True and r.json['is_active'] is True

    t = admin.post('/api/logs/rules/test', json=body(parse_rule_id=rid, sample=HDR + 'DENIED 10.1.2.3 http://x/'))
    assert t.json['ok'] and t.json['this_rule'], t.json
    assert t.json['event']['source_ip'] == '10.1.2.3' and t.json['event']['extra']['url'] == 'http://x/'

    t = admin.post('/api/logs/rules/test', json=body(sample=HDR + 'DENIED bad'))
    assert t.status_code == 200 and t.json['ok'] is False and 'MISSING_FIELD' in t.json['reason'], t.json

    r = admin.put(f'/api/logs/rules/{rid}', json=body(priority=600))
    assert r.status_code == 200 and r.json['priority'] == 600
    r = admin.patch(f'/api/logs/rules/{rid}/active', json={'is_active': False})
    assert r.json['is_active'] is False
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE menu = '파싱 규칙' AND target_id = %s",
                      (str(rid),)).fetchone()['n'] >= 3


@pytest.mark.parametrize('kw, word', [
    ({'match_pattern': '(a+)+$'}, '중첩'),
    ({'extract_pattern': '(?P<x'}, '추출 패턴'),
    ({'field_mapping': {'nope': 'source_ip'}}, '그룹'),
    ({'field_mapping': {'src_ip': 'extra'}}, '컴파일'),
    ({'priority': 32000}, '우선순위'),
    ({'category': 'SIEM_AUDIT'}, '분류'),
    ({'event_type_code': 'no_such_type'}, '이벤트 유형'),
    ({'event_type_code': 'siren_login_failed'}, 'siren_'),
    ({'match_pattern': r'(a+)+\p{L}'}, '중첩'),
])
def test_validation(admin, kw, word):
    r = admin.post('/api/logs/rules', json=body(**kw))
    assert r.status_code == 400 and word in r.json['error'], r.json


def test_duplicate_name_conflict(admin):
    assert admin.post('/api/logs/rules', json=body()).status_code == 201
    assert admin.post('/api/logs/rules', json=body()).status_code == 409


def test_protected_rules(admin, db):
    for name in ('Syslog 기본 (헤더만)',):
        rid = db.execute('SELECT parse_rule_id FROM parse_rule WHERE name = %s', (name,)).fetchone()['parse_rule_id']
        assert admin.patch(f'/api/logs/rules/{rid}/active', json={'is_active': False}).status_code == 400
        assert admin.put(f'/api/logs/rules/{rid}', json=body()).status_code == 400


def test_other_rule_takes_line_first(admin):
    # 'Syslog 기본' 보다 앞이지만 sshd 실패 줄은 우선순위가 더 작은 시드 규칙이 먼저 가져간다
    t = admin.post('/api/logs/rules/test', json=body(
        program_pattern='sshd', match_pattern='^Failed', extract_pattern='^Failed', field_mapping={}, priority=31000,
        sample='<38>Dec 14 10:00:05 web sshd[2211]: Failed password for root from 10.0.0.9 port 51234 ssh2'))
    assert t.status_code == 200 and t.json['ok'] and t.json['this_rule'] is False, t.json


def test_event_type_create(admin):
    r = admin.post('/api/logs/event-types', json={'event_type_code': 'zt_pr_denied', 'name': '시험', 'log_type_code': 'WEB'})
    assert r.status_code == 201 and r.json['default_severity'] == 'INFO'
    assert admin.post('/api/logs/event-types', json={'event_type_code': 'zt_pr_denied', 'name': 'x',
                                                      'log_type_code': 'WEB'}).status_code == 409
    for bad in ('Bad Code', 'siren_fake'):
        assert admin.post('/api/logs/event-types', json={'event_type_code': bad, 'name': 'x',
                                                          'log_type_code': 'WEB'}).status_code == 400


@pytest.mark.parametrize('role', ['ANALYST', 'VIEWER'])
def test_writes_admin_only(app, mk_user, role):
    u = mk_user(role)
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    assert c.post('/api/logs/rules', json=body()).status_code == 403
    assert c.post('/api/logs/rules/test', json=body(sample='x')).status_code == 403
    assert c.post('/api/logs/event-types', json={}).status_code == 403


def test_seed_rerun_keeps_custom_edit(admin, db):
    """웹에서 고친 시드 규칙은 시드 SQL 의 ON CONFLICT 갱신에서 빠진다 (WHERE NOT is_custom)."""
    row = db.execute("SELECT * FROM parse_rule WHERE name = 'Suricata 경보'").fetchone()
    assert row is not None
    edited = {k: row[k] for k in ('name', 'category', 'log_type_code', 'event_type_code', 'program_pattern',
                                  'match_pattern', 'extract_pattern', 'field_mapping', 'time_format')}
    try:
        assert admin.put(f"/api/logs/rules/{row['parse_rule_id']}", json=edited | {'priority': 95}).status_code == 200
        db.execute(SQL15)
        assert db.execute("SELECT priority FROM parse_rule WHERE name = 'Suricata 경보'").fetchone()['priority'] == 95
    finally:
        db.execute("UPDATE parse_rule SET is_custom = FALSE WHERE name = 'Suricata 경보'")
        db.execute(SQL15)


def test_seed_rule_rename_rejected_and_tie_order(admin, db):
    row = db.execute("SELECT * FROM parse_rule WHERE name = 'Suricata 경보'").fetchone()
    b = {k: row[k] for k in ('category', 'log_type_code', 'event_type_code', 'program_pattern', 'match_pattern',
                             'extract_pattern', 'field_mapping', 'time_format', 'priority')}
    r = admin.put(f"/api/logs/rules/{row['parse_rule_id']}", json=b | {'name': 'Suricata 경보 (이름 바꿈)'})
    assert r.status_code == 400 and '이름' in r.json['error']
    # 같은 우선순위의 새 규칙은 저장 후 기존 규칙 뒤에 선다 → 시험도 기존 규칙이 먼저 받아야 한다
    sample = '<173>Nov 29 22:00:05 ips suricata[1]: [1:2:3] X [Priority: 2] {TCP} 1.1.1.1:1 -> 2.2.2.2:2'
    t = admin.post('/api/logs/rules/test', json=b | {'name': P + 'tie', 'sample': sample})
    assert t.json['ok'] and t.json['this_rule'] is False and t.json['rule'] == 'Suricata 경보', t.json


def test_engine_rejects_self_event_from_raw(db):
    """DB 에 직접 넣은 규칙이라도 원문에서 siren_* 이벤트를 만들면 실패 (engine 가드)."""
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo
    from parser import engine
    rules, _ = engine.compile_rules([{'parse_rule_id': 1, 'name': 'x', 'category': 'NETWORK_FW', 'event_type_code': 'siren_login_failed',
                                      'time_format': None, 'program_pattern': 'sshd', 'match_pattern': '^', 'extract_pattern': '^',
                                      'field_mapping': {}}])
    with pytest.raises(engine.ParseFail) as e:
        engine.parse('<38>Dec 14 10:00:05 h sshd[1]: hi', datetime.now(timezone.utc), rules,
                     {'siren_login_failed': 'AUTH'}, ZoneInfo('Asia/Seoul'), 10 ** 9)
    assert e.value.code == 'BAD_EVENT_TYPE'

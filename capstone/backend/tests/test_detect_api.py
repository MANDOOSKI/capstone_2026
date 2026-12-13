"""영역 5 API: 규칙 검증 · 권한 · 경보 처리 · VIEWER 가림 · 페이징 · dev 탐지."""
import pytest

from config import Config
from conftest import do_login, mk_target, setting, uniq_ip
from database.db import connect
from detectsupport import PREFIX, alert_of, cur, env, ev, mk_rule, threats_of, uid  # noqa: F401
from services import detect


def as_role(app, mk_user, role):
    u = mk_user(role)
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    return c


def rule_body(**kw):
    b = {'name': PREFIX + uid(), 'detect_method': 'CONDITION', 'severity': 'LOW', 'event_type_code': 'ssh_auth_failed',
         'conditions': []}
    return b | kw


def cond(op='regex', value='abc', field='extra.x'):
    return {'field': field, 'op': op, 'value': value}


@pytest.fixture
def admin(app, mk_user, cur):   # cur: 끝나면 'zt-' 규칙 정리
    return as_role(app, mk_user, 'ADMIN')


# ───────── 규칙 등록 검증 ─────────

@pytest.mark.parametrize('pattern', ['(a+)+$', '(a|aa)*b', '(a*)*', '(.*a)+', '(a|a)+'])
def test_dangerous_regex_rejected(admin, pattern):
    r = admin.post('/api/rules', json=rule_body(conditions=[cond(value=pattern)]))
    assert r.status_code == 400 and '정규식' in r.json['error']


@pytest.mark.parametrize('pattern', ['/bin/(ba)?sh', r'^Failed password for (invalid user )?\S+', '(ab|ac)+'])
def test_safe_regex_accepted(admin, pattern):
    assert admin.post('/api/rules', json=rule_body(conditions=[cond(value=pattern)])).status_code == 201


def test_message_field_ops(admin):
    """원문(message)은 포함 · 정규식만, 예외 필드로는 못 쓴다. 이벤트 유형 없이 원문 조건만으로 등록할 수 있다."""
    for op in ('contains', 'regex'):
        assert admin.post('/api/rules', json=rule_body(event_type_code=None,
                                                        conditions=[cond(op, 'attack', 'message')])).status_code == 201
    for op, v in (('eq', 'x'), ('in', ['x']), ('between', '1-2')):
        r = admin.post('/api/rules', json=rule_body(conditions=[cond(op, v, 'message')]))
        assert r.status_code == 400 and 'message' in r.json['error']
    assert admin.post('/api/rules', json=rule_body(exceptions={'message': ['x']})).status_code == 400


def test_regex_too_long_or_invalid(admin):
    n = int(setting('detect.regex_max_len'))
    assert admin.post('/api/rules', json=rule_body(conditions=[cond(value='a' * (n + 1))])).status_code == 400
    assert admin.post('/api/rules', json=rule_body(conditions=[cond(value='(')])).status_code == 400
    assert admin.post('/api/rules', json=rule_body(conditions=[cond(value='a' * n)])).status_code == 201


def thr(**kw):
    return rule_body(detect_method='THRESHOLD', group_by='SOURCE_IP', time_window_sec=60, threshold_count=3) | kw


def test_window_suppress_condition_limits(admin):
    wmax, smax = int(setting('detect.time_window_max_sec')), int(setting('detect.suppress_max_sec'))
    cmax, imax = int(setting('detect.rule_conditions_max')), int(setting('detect.in_list_max'))
    post = lambda b: admin.post('/api/rules', json=b).status_code   # noqa: E731
    assert post(thr(time_window_sec=wmax + 1)) == 400
    assert post(thr(time_window_sec=wmax)) == 201
    assert post(thr(time_window_sec=0)) == 400
    assert post(thr(suppress_sec=smax + 1)) == 400
    assert post(thr(suppress_sec=smax)) == 201
    assert post(thr(suppress_sec=-1)) == 400
    assert post(rule_body(conditions=[cond('eq', 'x')] * (cmax + 1))) == 400
    assert post(rule_body(conditions=[cond('eq', 'x')] * cmax)) == 201
    big = {'field': 'host_name', 'op': 'in', 'value': [str(i) for i in range(imax + 1)]}
    assert post(rule_body(conditions=[big])) == 400
    assert post(rule_body(conditions=[big | {'value': big['value'][:imax]}])) == 201


def test_threshold_requires_event_or_log_type(admin):
    assert admin.post('/api/rules', json=thr(event_type_code=None)).status_code == 400
    r = admin.post('/api/rules', json=thr(event_type_code=None, log_type_code='AUTH'))
    assert r.status_code == 201
    # 수정으로 유형을 비우는 것도 거절
    rid = r.json['rule_id'] if 'rule_id' in r.json else r.json['id']
    assert admin.put(f'/api/rules/{rid}', json=thr(event_type_code=None, log_type_code=None)).status_code == 400


def test_update_rejects_dangerous_regex(admin):
    r = admin.post('/api/rules', json=rule_body(conditions=[cond(value='abc')]))
    rid = r.json['rule_id'] if 'rule_id' in r.json else r.json['id']
    assert admin.put(f'/api/rules/{rid}', json=rule_body(conditions=[cond(value='(a+)+$')])).status_code == 400


# ───────── 규칙 쓰기 권한 ─────────

def test_rule_writes_admin_only(app, mk_user, admin, db):
    mine = admin.post('/api/rules', json=rule_body(conditions=[cond('eq', 'x')]))
    assert mine.status_code == 201
    rid = mine.json.get('rule_id', mine.json.get('id'))
    for role in ('ANALYST', 'VIEWER'):
        c = as_role(app, mk_user, role)
        assert c.post('/api/rules', json=rule_body(conditions=[cond('eq', 'x')])).status_code == 403
        assert c.put(f'/api/rules/{rid}', json=rule_body(name=PREFIX + 'x', conditions=[cond('eq', 'x')])).status_code == 403
        assert c.patch(f'/api/rules/{rid}/active', json={'is_active': False}).status_code == 403
        assert c.delete(f'/api/rules/{rid}').status_code == 403
        assert c.get('/api/rules').status_code == 200          # 조회는 가능
    row = db.execute('SELECT name, is_active, deleted_at, version FROM detection_rule WHERE rule_id = %s', (rid,)).fetchone()
    assert row['deleted_at'] is None and row['is_active'] and row['version'] == 1
    # ADMIN 은 모두 가능
    assert admin.put(f'/api/rules/{rid}', json=rule_body(name=PREFIX + 'y', conditions=[cond('eq', 'x')])).status_code == 200
    assert admin.patch(f'/api/rules/{rid}/active', json={'is_active': False}).status_code == 200
    assert admin.delete(f'/api/rules/{rid}').status_code == 204


# ───────── 경보 처리 · 감사 ─────────

def mk_alert(db, severity='HIGH', title=None):
    rid = mk_rule(db, method='CONDITION', group_by=None, conditions=[cond('eq', 'x')])
    t = db.execute(
        """
        INSERT INTO threat_event (threat_no, rule_id, rule_version, first_event_time, last_event_time, group_key,
                                  log_type_code, severity, original_severity, evidence)
        VALUES (%s, %s, 1, now(), now(), 'k', 'AUTH', %s, %s, '{}'::jsonb) RETURNING threat_id
        """, ('T-' + uid() * 2, rid, severity, severity)).fetchone()['threat_id']
    return db.execute("INSERT INTO alert (alert_no, threat_id, severity, title) VALUES (%s, %s, %s, %s) RETURNING alert_id",
                      ('ALT-T' + uid(), t, severity, title or 'title')).fetchone()['alert_id']


def audit_rows(db, alert_id):
    return db.execute("SELECT * FROM admin_audit_log WHERE target_table = 'alert' AND target_id = %s AND action = 'UPDATE' "
                      "ORDER BY audit_id", (str(alert_id),)).fetchall()


def test_alert_status_operator_ok_viewer_forbidden_and_audited(app, mk_user, cur, db):
    aid = mk_alert(db)
    viewer = as_role(app, mk_user, 'VIEWER')
    assert viewer.patch(f'/api/alerts/{aid}/status', json={'status': 'ACK'}).status_code == 403
    assert viewer.patch(f'/api/alerts/{aid}/false-positive', json={'is_false_positive': True}).status_code == 403
    assert db.execute('SELECT status FROM alert WHERE alert_id = %s', (aid,)).fetchone()['status'] == 'NEW'
    assert audit_rows(db, aid) == []

    analyst = as_role(app, mk_user, 'ANALYST')
    r = analyst.patch(f'/api/alerts/{aid}/status', json={'status': 'ACK'})
    assert r.status_code == 200 and r.json['status'] == 'ACK'
    (a,) = audit_rows(db, aid)
    assert a['before_value'] == {'status': 'NEW'} and a['after_value'] == {'status': 'ACK'}
    assert 'ACK' in a['summary']
    assert analyst.patch(f'/api/alerts/{aid}/status', json={'status': 'NEW'}).status_code == 409   # 되돌리기 불가

    r = analyst.patch(f'/api/alerts/{aid}/false-positive', json={'is_false_positive': True, 'comment': '정상 점검'})
    assert r.status_code == 200 and r.json['is_false_positive'] is True
    rows = audit_rows(db, aid)
    assert len(rows) == 2 and rows[1]['after_value']['is_false_positive'] is True and '오탐' in rows[1]['summary']
    r = analyst.patch(f'/api/alerts/{aid}/false-positive', json={'is_false_positive': False})
    assert len(audit_rows(db, aid)) == 3
    r = analyst.patch(f'/api/alerts/{aid}/false-positive', json={'is_false_positive': False})   # 변화 없음 -> 기록 없음
    assert len(audit_rows(db, aid)) == 3


# ───────── VIEWER 가림 ─────────

@pytest.fixture
def masked(env, db, cfg):
    """로그인 실패 계열 + 계정 기준 규칙으로 만든 위협 · 경보. (threat_id, alert_id, secret, host, raw)"""
    secret, host = 'Pw-' + uid(), 'h-' + uid()
    raw = f'sshd: Invalid user {secret} from 1.2.3.4'
    rid = mk_rule(db, method='CONDITION', group_by='USER_ACCOUNT', conditions=[cond('regex', '^Pw-', 'user_account')])
    tgt = mk_target(db, active=False)
    ev(db, tgt, user_account=secret, host_name=host, source_ip=uniq_ip(), message=raw,
       extra={'program': 'sshd', 'COMMAND': 'rm -rf ' + secret})
    assert detect.run_once(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    return t['threat_id'], alert_of(db, t['threat_id'])['alert_id'], secret, host, raw


def test_threat_detail_viewer_masked(app, mk_user, masked):
    tid, aid, secret, host, raw = masked
    d = as_role(app, mk_user, 'VIEWER').get(f'/api/threats/{tid}').json
    assert secret not in str(d)                                   # 어디에도 계정 · 원문 값이 없다
    (log,) = d['logs']
    assert log['raw_message'] is None and log['masked'] is True
    assert log['user_account'] is None and log['user_masked'] is True
    assert d['evidence']['observed'] is None and d['evidence']['observed_masked'] is True
    assert d['threat']['group_key'] is None and d['threat']['group_key_masked'] is True
    lst = as_role(app, mk_user, 'VIEWER').get('/api/threats?size=200').json['content']
    assert all(secret not in str(x) for x in lst)


@pytest.mark.parametrize('role', ['ADMIN', 'ANALYST'])
def test_threat_detail_privileged_sees_raw(app, mk_user, masked, role):
    tid, aid, secret, host, raw = masked
    d = as_role(app, mk_user, role).get(f'/api/threats/{tid}').json
    (log,) = d['logs']
    assert log['raw_message'] == raw and log['user_account'] == secret and log['masked'] is False
    assert d['threat']['group_key'] == f'{secret}@{host}' and d['evidence']['observed_masked'] is False


def test_group_key_mask_kept_after_rule_change(app, mk_user, masked, db):
    """보안점검: 탐지 당시 가림 판단을 근거에 남긴다 → 규칙을 바꿔도 VIEWER 에게 계속 숨김."""
    tid, aid, secret, host, raw = masked
    t = db.execute('SELECT rule_id, evidence FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()
    assert t['evidence']['mask_group_key'] is True
    db.execute("UPDATE detection_rule SET group_by = 'SOURCE_IP', event_type_code = 'sudo_exec' WHERE rule_id = %s",
               (t['rule_id'],))
    d = as_role(app, mk_user, 'VIEWER').get(f'/api/threats/{tid}').json
    assert d['threat']['group_key'] is None and d['threat']['group_key_masked'] is True


def test_evidence_cond_masked_for_viewer(app, mk_user, masked, db):
    tid, aid, secret, host, raw = masked
    v = as_role(app, mk_user, 'VIEWER').get(f'/api/threats/{tid}').json['evidence']
    assert '^Pw-' not in v['cond'] and '***' in v['cond'] and v['cond_masked'] is True
    a = as_role(app, mk_user, 'ADMIN').get(f'/api/threats/{tid}').json['evidence']
    assert '^Pw-' in a['cond'] and a['cond_masked'] is False
    # cond_viewer 가 없는 예전 행: 민감 필드가 있으면 통째로 숨김
    db.execute("UPDATE threat_event SET evidence = evidence - 'cond_viewer' WHERE threat_id = %s", (tid,))
    v = as_role(app, mk_user, 'VIEWER').get(f'/api/threats/{tid}').json['evidence']
    assert v['cond'] is None and v['cond_masked'] is True


def test_alert_detail_and_list_have_no_account(app, mk_user, masked):
    tid, aid, secret, host, raw = masked
    c = as_role(app, mk_user, 'VIEWER')
    a = c.get(f'/api/alerts/{aid}').json
    assert secret not in a['title'] and host in a['title']
    assert secret not in str(c.get('/api/alerts?size=200').json)


# ───────── 페이징 ─────────

@pytest.mark.parametrize('path', ['/api/threats', '/api/alerts'])
@pytest.mark.parametrize('q', ['page=abc', 'size=abc', 'page=1.5', 'page=1000000&size=200', 'page=5001&size=200'])
def test_paging_invalid_400(logged, path, q):
    client, _ = logged
    assert client.get(f'{path}?{q}').status_code == 400


@pytest.mark.parametrize('path', ['/api/threats', '/api/alerts'])
def test_paging_valid_and_clamped(logged, path):
    client, _ = logged
    assert client.get(f'{path}?page=0&size=10').status_code == 200
    r = client.get(f'{path}?page=-3&size=9999')
    assert r.status_code == 200 and r.json['page'] == 0 and r.json['size'] == 200


# ───────── dev 탐지 ─────────

pytestmark_dev = pytest.mark.skipif(Config.APP_PROFILE != 'dev', reason='APP_PROFILE=dev 에서만')


@pytestmark_dev
def test_dev_requires_admin(app, mk_user):
    for role in ('ANALYST', 'VIEWER'):
        c = as_role(app, mk_user, role)
        assert c.post('/api/dev/detect', json={}).status_code == 403
        assert c.post('/api/dev/simulate/sudo-root', json={}).status_code == 403
    assert app.test_client().post('/api/dev/detect', json={}).status_code == 401


@pytestmark_dev
def test_dev_unknown_scenario(admin):
    assert admin.post('/api/dev/simulate/nope', json={}).status_code == 400


@pytestmark_dev
def test_dev_uses_prefixed_inactive_targets(admin, db, cur):
    plain = db.execute("SELECT 1 FROM collect_target WHERE name = 'db-01' AND deleted_at IS NULL").fetchone()
    made = None if plain else mk_target(db, active=False)
    if made:
        db.execute("UPDATE collect_target SET name = 'db-01' WHERE target_id = %s", (made['target_id'],))
    try:
        assert admin.post('/api/dev/simulate/sudo-root', json={}).status_code == 200
        row = db.execute(
            "SELECT t.name, t.is_active FROM normalized_event e JOIN collect_target t USING (target_id) "
            "WHERE e.host_name = 'db-01' AND e.event_type_code = 'sudo_exec' ORDER BY e.event_id DESC LIMIT 1").fetchone()
        assert row['name'] == 'dev-db-01' and row['is_active'] is False    # 이름이 같은 일반 대상은 쓰지 않는다
    finally:
        if made:
            db.execute('DELETE FROM collect_target WHERE target_id = %s', (made['target_id'],))


@pytestmark_dev
def test_dev_detect_runs_for_admin(admin, db, cur):
    assert admin.post('/api/dev/simulate/sudo-root', json={}).status_code == 200
    db.execute("UPDATE normalized_event SET created_at = now() - interval '1 minute' WHERE created_at > now() - interval '30 seconds'")
    r = admin.post('/api/dev/detect', json={})
    assert r.status_code == 200 and set(r.json) == {'processed', 'created', 'last_event_id', 'skipped'}
    assert r.json['skipped'] is False and r.json['processed'] >= 1


@pytestmark_dev
def test_dev_detect_skips_when_locked(admin, cfg, cur):
    holder = connect(cfg)
    try:
        holder.execute('SELECT pg_try_advisory_xact_lock(%s)', (int(setting('detect.advisory_lock_key')),))
        r = admin.post('/api/dev/detect', json={})
        assert r.status_code == 200 and r.json['skipped'] is True and r.json['processed'] == 0
    finally:
        holder.rollback()
        holder.close()

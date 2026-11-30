"""영역 4 로그 분석 · 위험 등급 관리: 3줄 요약 · 연관 이벤트 · 재정의 요청/승인/반려/취소 · 권한 · VIEWER 가림."""
from datetime import datetime, timedelta

import pytest

import run
from conftest import do_login, mk_target, setting, uniq_ip
from database.db import connect
from detectsupport import cur, env, ev, mk_rule, threats_of, alert_of, uid  # noqa: F401
from services import analysis, detect
from services.common import KST

_c = connect(run.app.config)
HAS_TABLE = _c.execute("SELECT to_regclass('severity_override') IS NOT NULL AS b").fetchone()['b']
_c.close()
needs_table = pytest.mark.skipif(not HAS_TABLE, reason='database/10_analysis.sql 미적용 (init_db.sh 로 적용 필요)')



def as_role(app, mk_user, role):
    u = mk_user(role)
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    return c, u


@pytest.fixture
def clean(db, cur):
    """cur 정리 전에 이 테스트가 만든 재정의 요청을 지운다 (threat_event FK)."""
    base = db.execute('SELECT coalesce(max(threat_id), 0) AS m FROM threat_event').fetchone()['m']
    yield
    if HAS_TABLE:
        db.execute('DELETE FROM severity_override WHERE threat_id > %s', (base,))


@pytest.fixture
def policy(db):
    """INFO = 경보 없음, 그 밖 = 즉시 (끝나면 되돌림)."""
    saved = db.execute('SELECT * FROM alert_policy').fetchall()
    db.execute("UPDATE alert_policy SET alert_mode = CASE severity WHEN 'INFO' THEN 'NONE' ELSE 'IMMEDIATE' END, "
               "threshold_count = NULL, threshold_window_sec = NULL")
    yield
    for p in saved:
        db.execute('UPDATE alert_policy SET alert_mode = %s, threshold_count = %s, threshold_window_sec = %s '
                   'WHERE severity = %s', (p['alert_mode'], p['threshold_count'], p['threshold_window_sec'], p['severity']))


@pytest.fixture
def tgt(db):
    return mk_target(db, active=False)


def make_threat(db, cfg, tgt, severity='LOW', ip='new', user='new', context=True):
    """조건 기반 규칙(ssh_auth_failed) 하나로 위협 1건. context: 같은 IP 의 다른 이벤트(로그인 성공) 1건을 먼저 넣는다."""
    ip = uniq_ip() if ip == 'new' else ip
    user = 'Pw-' + uid() if user == 'new' else user   # 아이디 칸에 잘못 친 비밀번호 역할 (테스트마다 다름)
    rid = mk_rule(db, method='CONDITION', group_by='SOURCE_IP' if ip else None, severity=severity)
    if context and ip:
        ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account='alice', host_name='h1',
           event_time=datetime.now(KST) - timedelta(hours=1))
    ev(db, tgt, source_ip=ip, user_account=user, host_name='h1')
    assert detect.run_once(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    return t


# ───────── 3줄 요약 ─────────

def test_summary_made_by_detector_and_viewer_variant(env, clean, policy, db, cfg, tgt):
    t = make_threat(db, cfg, tgt)
    SECRET = t['user_account']
    assert t['summary_generated_at'] is not None
    lines = t['flow_summary'].split('\n')
    a = alert_of(db, t['threat_id'])
    assert len(lines) == 2   # 3줄(판정)은 읽을 때 만든다
    assert str(t['source_ip']) in lines[0] and SECRET in lines[0] and '1건' in lines[0]
    assert '로그인 성공' in lines[1] or 'ssh_login_success' in lines[1]   # 같은 IP 의 다른 이벤트 (유형 이름)
    assert a['alert_no']
    viewer = t['evidence']['summary_viewer']
    assert len(viewer) == 2 and SECRET not in ''.join(viewer) and '계정(가림)' in viewer[0]
    assert viewer[1:] == lines[1:]


@needs_table
def test_summary_lazy_fill_once_and_viewer_masked(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt)
    SECRET = t['user_account']
    db.execute("UPDATE threat_event SET flow_summary = NULL, summary_generated_at = NULL, "
               "evidence = evidence - 'summary_viewer' WHERE threat_id = %s", (t['threat_id'],))
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = an.get(f"/api/analysis/threats/{t['threat_id']}")
    assert r.status_code == 200 and len(r.json['summary']) == 3 and SECRET in r.json['summary'][0]
    row = db.execute('SELECT * FROM threat_event WHERE threat_id = %s', (t['threat_id'],)).fetchone()
    assert row['flow_summary'] is not None and row['summary_generated_at'] is not None
    # 한 번 만든 뒤에는 다시 만들지 않는다
    db.execute("UPDATE threat_event SET flow_summary = 'a\nb\nc' WHERE threat_id = %s", (t['threat_id'],))
    assert an.get(f"/api/analysis/threats/{t['threat_id']}").json['summary'][:2] == ['a', 'b']
    vw, _ = as_role(app, mk_user, 'VIEWER')
    v = vw.get(f"/api/analysis/threats/{t['threat_id']}").json
    assert SECRET not in str(v) and len(v['summary']) == 3
    assert v['threat']['user_account'] is None and v['threat']['user_masked'] is True
    # 상세 threat 에 목록 항목 필드도 있다 (딥 링크)
    d = an.get(f"/api/analysis/threats/{t['threat_id']}").json['threat']
    assert d['source_ip'] == str(t['source_ip']) and d['user_account'] == SECRET and d['event_type_name']
    assert d['alert_no'] and d['has_pending_override'] is False and d['log_type_code'] == 'AUTH'


@needs_table
def test_detail_404(app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert an.get('/api/analysis/threats/999999999').status_code == 404


# ───────── 재정의 요청 · 처리 ─────────

def req(c, tid, to='HIGH', reason='오탐 아님, 실제 공격'):
    return c.post(f'/api/analysis/threats/{tid}/overrides', json={'to_severity': to, 'reason': reason})


@needs_table
def test_permission_matrix_and_self_approval(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    vw, _ = as_role(app, mk_user, 'VIEWER')
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad1, _ = as_role(app, mk_user, 'ADMIN')
    ad2, _ = as_role(app, mk_user, 'ADMIN')
    assert req(vw, tid).status_code == 403
    r = req(ad1, tid)
    assert r.status_code == 201 and r.json['status'] == 'PENDING' and r.json['from_severity'] == 'LOW'
    oid = r.json['override_id']
    for c in (vw, an):
        assert c.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 403
        assert c.post(f'/api/analysis/overrides/{oid}/reject', json={}).status_code == 403
    assert ad1.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 403   # 본인 요청
    assert ad1.post(f'/api/analysis/overrides/{oid}/reject', json={}).status_code == 403
    assert an.post(f'/api/analysis/overrides/{oid}/cancel', json={}).status_code == 403     # 남의 요청
    a = ad2.post(f'/api/analysis/overrides/{oid}/approve', json={'comment': '확인'})
    assert a.status_code == 200 and a.json['status'] == 'APPROVED' and a.json['process_comment'] == '확인'
    assert a.json['can_process'] is False and a.json['can_cancel'] is False
    assert ad2.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 409   # 이미 처리
    assert ad2.post('/api/analysis/overrides/999999999/approve', json={}).status_code == 404
    # ANALYST 도 요청 가능 · 본인 취소 가능
    r = req(an, tid, to='MEDIUM')
    assert r.status_code == 201 and r.json['can_cancel'] is True and r.json['can_process'] is False
    c = an.post(f"/api/analysis/overrides/{r.json['override_id']}/cancel", json={})
    assert c.status_code == 200 and c.json['status'] == 'CANCELED'
    assert an.post(f"/api/analysis/overrides/{r.json['override_id']}/cancel", json={}).status_code == 409


@needs_table
def test_db_check_blocks_self_processing(env, clean, policy, db, cfg, tgt, mk_user):
    import psycopg
    tid = make_threat(db, cfg, tgt)['threat_id']
    u = mk_user('ADMIN')
    oid = db.execute("INSERT INTO severity_override (threat_id, from_severity, to_severity, reason, requested_by) "
                     "VALUES (%s, 'LOW', 'HIGH', 'x', %s) RETURNING override_id", (tid, u['user_id'])).fetchone()['override_id']
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute('UPDATE severity_override SET processed_by = requested_by WHERE override_id = %s', (oid,))


@needs_table
def test_single_pending_and_validation(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    n = int(setting('analysis.override_reason_max'))
    assert req(an, tid, to='BOGUS').status_code == 400
    assert req(an, tid, to='LOW').status_code == 400              # 현재 등급과 같음
    assert req(an, tid, reason='   ').status_code == 400
    r = req(an, tid, reason='x' * (n + 1))
    assert r.status_code == 400 and f'{n}자' in r.json['error']
    assert req(an, 999999999).status_code == 404
    first = req(an, tid, reason='x' * n)
    assert first.status_code == 201
    assert req(an, tid, to='CRITICAL').status_code == 409          # 대기 중 요청 하나
    an.post(f"/api/analysis/overrides/{first.json['override_id']}/cancel", json={})
    assert req(an, tid, to='CRITICAL').status_code == 201
    lst = an.get(f'/api/analysis/threats?from={datetime.now(KST):%Y-%m-%d}&to={datetime.now(KST):%Y-%m-%d}&size=200')
    item = next(x for x in lst.json['content'] if x['threat_id'] == tid)
    assert item['has_pending_override'] is True


@needs_table
def test_stale_request_409(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid).json['override_id']
    db.execute("UPDATE threat_event SET severity = 'MEDIUM' WHERE threat_id = %s", (tid,))
    assert ad.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 409
    assert db.execute('SELECT status FROM severity_override WHERE override_id = %s', (oid,)).fetchone()['status'] == 'PENDING'
    r = ad.post(f'/api/analysis/overrides/{oid}/reject', json={'comment': '등급이 이미 바뀜'})   # 반려는 가능
    assert r.status_code == 200 and r.json['status'] == 'REJECTED'
    assert db.execute('SELECT severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()['severity'] == 'MEDIUM'


@needs_table
def test_upgrade_creates_alert_per_policy(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt, severity='INFO')
    SECRET = t['user_account']
    tid = t['threat_id']
    assert alert_of(db, tid) is None                                # INFO = 경보 없음
    ev_sev = db.execute('SELECT ne.severity FROM threat_event_link l JOIN normalized_event ne '
                        'ON ne.event_id = l.event_id AND ne.event_time = l.event_time WHERE l.threat_id = %s',
                        (tid,)).fetchone()['severity']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, admin = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid, to='HIGH').json['override_id']
    assert ad.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 200
    a = alert_of(db, tid)
    assert a is not None and a['severity'] == 'HIGH' and a['status'] == 'NEW'
    assert SECRET not in a['title'] and a['title'].startswith('zt-')
    hist = db.execute('SELECT * FROM alert_history WHERE alert_id = %s ORDER BY history_id', (a['alert_id'],)).fetchall()
    assert [(h['action'], h['from_value'], h['to_value']) for h in hist] == [('STATUS', None, 'NEW'), ('SEVERITY', 'INFO', 'HIGH')]
    assert hist[1]['actor_id'] == admin['user_id']
    row = db.execute('SELECT severity, original_severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()
    assert row['severity'] == 'HIGH' and row['original_severity'] == 'INFO'
    after = db.execute('SELECT ne.severity FROM threat_event_link l JOIN normalized_event ne '
                       'ON ne.event_id = l.event_id AND ne.event_time = l.event_time WHERE l.threat_id = %s',
                       (tid,)).fetchone()['severity']
    assert after == ev_sev                                          # normalized_event 는 바꾸지 않는다
    # 다시 INFO 로 내리면(정책 NONE) 경보는 그대로 두고 등급만
    oid = req(an, tid, to='INFO').json['override_id']
    assert ad.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 200
    assert alert_of(db, tid)['severity'] == 'INFO'


@needs_table
def test_closed_alert_not_reopened_and_audit(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt, severity='LOW')['threat_id']
    a = alert_of(db, tid)
    db.execute("UPDATE alert SET status = 'RESOLVED', is_false_positive = true WHERE alert_id = %s", (a['alert_id'],))
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid, to='CRITICAL').json['override_id']
    assert ad.post(f'/api/analysis/overrides/{oid}/approve', json={}).status_code == 200   # 의견 생략 가능 (본문 {})
    b = alert_of(db, tid)
    assert (b['status'], b['is_false_positive'], b['severity']) == ('RESOLVED', True, 'CRITICAL')
    assert db.execute("SELECT count(*) AS n FROM alert WHERE threat_id = %s", (tid,)).fetchone()['n'] == 1
    h = db.execute("SELECT * FROM alert_history WHERE alert_id = %s AND action = 'SEVERITY'", (a['alert_id'],)).fetchall()
    assert [(x['from_value'], x['to_value']) for x in h] == [('LOW', 'CRITICAL')]
    oid2 = req(an, tid, to='LOW').json['override_id']
    an.post(f'/api/analysis/overrides/{oid2}/cancel', json={})
    oid3 = req(an, tid, to='HIGH').json['override_id']
    ad.post(f'/api/analysis/overrides/{oid3}/reject', json={'comment': '근거 부족'})
    acts = db.execute("SELECT target_id, action FROM admin_audit_log WHERE target_table = 'severity_override' "
                      "AND target_id = ANY(%s) ORDER BY audit_id", ([str(oid), str(oid2), str(oid3)],)).fetchall()
    assert [(x['target_id'], x['action']) for x in acts] == [
        (str(oid), 'CREATE'), (str(oid), 'APPROVE'), (str(oid2), 'CREATE'), (str(oid2), 'CANCEL'),
        (str(oid3), 'CREATE'), (str(oid3), 'REJECT')]


@needs_table
def test_override_list_flags_and_filters(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    oid = req(an, tid).json['override_id']
    def find(c, status='PENDING'):
        r = c.get(f'/api/analysis/overrides?status={status}&size=200')
        assert r.status_code == 200 and {'content', 'total', 'page', 'size'} <= set(r.json)
        return next((x for x in r.json['content'] if x['override_id'] == oid), None)
    assert find(ad)['can_process'] is True and find(ad)['can_cancel'] is False
    assert find(an)['can_process'] is False and find(an)['can_cancel'] is True
    assert find(vw)['can_process'] is False and find(vw)['can_cancel'] is False
    assert find(an)['requested_by'] and find(an)['threat_no']
    assert vw.get('/api/analysis/overrides?status=BOGUS').status_code == 400
    an.post(f'/api/analysis/overrides/{oid}/cancel', json={})
    assert find(an) is None and find(an, 'ALL')['status'] == 'CANCELED' and find(an, 'CANCELED')
    detail = an.get(f'/api/analysis/threats/{tid}').json
    assert [o['override_id'] for o in detail['overrides']] == [oid]


# ───────── 연관 이벤트 ─────────

@needs_table
def test_related_by_ip_and_user(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt)
    tid, ip, SECRET = t['threat_id'], str(t['source_ip']), t['user_account']
    an, _ = as_role(app, mk_user, 'ANALYST')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    r = an.get(f'/api/analysis/threats/{tid}/related?by=ip')
    assert r.status_code == 200 and r.json['total'] == 2
    types = [x['event_type_code'] for x in r.json['content']]
    assert types == ['ssh_auth_failed', 'ssh_login_success']        # 최근순
    assert all(x['source_ip'] == ip and x['event_type_name'] and x['target_name'] for x in r.json['content'])
    v = vw.get(f'/api/analysis/threats/{tid}/related?by=ip').json['content']
    assert v[0]['user_account'] is None and v[0]['user_masked'] is True and v[1]['user_account'] == 'alice'
    assert vw.get(f'/api/analysis/threats/{tid}/related?by=user').status_code == 403
    u = an.get(f'/api/analysis/threats/{tid}/related?by=user')
    assert u.status_code == 200 and u.json['total'] == 1 and u.json['content'][0]['user_account'] == SECRET
    assert an.get(f'/api/analysis/threats/{tid}/related?by=host').status_code == 400
    assert an.get(f'/api/analysis/threats/{tid}/related?size=1').json['content'][0]['event_type_code'] == 'ssh_auth_failed'
    assert an.get('/api/analysis/threats/999999999/related?by=ip').status_code == 404


@needs_table
def test_related_400_without_ip_or_account(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt, ip=None, user=None)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert an.get(f'/api/analysis/threats/{tid}/related?by=ip').status_code == 400
    assert an.get(f'/api/analysis/threats/{tid}/related?by=user').status_code == 400
    s = an.get(f'/api/analysis/threats/{tid}').json['summary']
    assert len(s) == 3 and '연관 이벤트를 찾지 않음' in s[1]


# ───────── 분석 결과 목록 ─────────

@needs_table
def test_list_filters_paging_and_masking(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt, severity='MEDIUM')
    SECRET = t['user_account']
    an, _ = as_role(app, mk_user, 'ANALYST')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    today = f'{datetime.now(KST):%Y-%m-%d}'
    base = f'/api/analysis/threats?from={today}&to={today}'
    r = an.get(base + '&severity=MEDIUM&log_type=AUTH&size=200')
    assert r.status_code == 200 and set(r.json) == {'content', 'total', 'page', 'size'}
    item = next(x for x in r.json['content'] if x['threat_id'] == t['threat_id'])
    keys = {'threat_id', 'threat_no', 'detected_at', 'first_event_time', 'last_event_time', 'rule_name',
            'event_type_code', 'event_type_name', 'log_type_code', 'severity', 'source_ip', 'user_account',
            'group_key', 'alert_id', 'alert_no', 'has_pending_override'}
    assert keys <= set(item) and item['user_account'] == SECRET and item['event_type_code'] == 'ssh_auth_failed'
    assert item['alert_no'] == alert_of(db, t['threat_id'])['alert_no']
    v = next(x for x in vw.get(base + '&size=200').json['content'] if x['threat_id'] == t['threat_id'])
    assert v['user_account'] is None and v['user_masked'] is True
    assert all(x['severity'] == 'HIGH' for x in an.get(base + '&severity=HIGH&size=200').json['content'])
    assert not any(x['threat_id'] == t['threat_id'] for x in an.get(base + '&log_type=WEB&size=200').json['content'])
    assert an.get('/api/analysis/threats').status_code == 400                     # 기간 필수
    assert an.get(base + '&severity=BOGUS').status_code == 400
    assert an.get(f'/api/analysis/threats?from={today}&to=2000-01-01').status_code == 400
    assert an.get(base + '&page=abc').status_code == 400
    assert an.get(base + '&size=999').json['size'] == 200
    assert an.get(base + '&size=1').json['size'] == 1


# ───────── DDL 길이 = 설정 ─────────

@needs_table
@pytest.mark.parametrize('column,key,default', [
    ('reason', analysis.REASON_KEY, analysis.REASON_DEFAULT),
    ('process_comment', analysis.COMMENT_KEY, analysis.COMMENT_DEFAULT),
])
def test_ddl_length_matches_setting(db, column, key, default):
    n = db.execute("SELECT character_maximum_length AS n FROM information_schema.columns "
                   "WHERE table_name = 'severity_override' AND column_name = %s", (column,)).fetchone()['n']
    assert n == int(setting(key)) == default


def test_message_particle():
    assert analysis._josa('처리 의견', '은', '는') == '은'
    assert analysis._josa('변경 사유', '을', '를') == '를'

"""영역 4 보강 테스트 (test_analysis.py 의 빈 곳): 동시성 · 하향 승인 · 정책 · 로그인 실패 계열 가림 · 연관 범위 경계 ·
페이징 · 입력 검증."""
import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from conftest import do_login, setting, uniq_ip
from detectsupport import alert_of, cur, env, ev, mk_rule, threats_of, uid  # noqa: F401
from services import detect, settings
from services.common import KST, MASK_USER_EVENT_TYPES
from test_analysis import as_role, clean, make_threat, needs_table, policy, req, tgt  # noqa: F401

UTC = timezone.utc
pytestmark = needs_table
O = '/api/analysis/overrides'


def approve(c, oid, **b):
    return c.post(f'{O}/{oid}/approve', json=b)


def race(*calls):
    """호출들을 동시에 시작해 상태 코드 목록을 돌려준다."""
    bar, out = threading.Barrier(len(calls)), [None] * len(calls)

    def work(i, f):
        bar.wait()
        out[i] = f().status_code
    ts = [threading.Thread(target=work, args=(i, f)) for i, f in enumerate(calls)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert None not in out, '스레드 미종료'
    return out


def sev_hist(db, alert_id):
    return [(h['from_value'], h['to_value']) for h in db.execute(
        "SELECT * FROM alert_history WHERE alert_id = %s AND action = 'SEVERITY' ORDER BY history_id", (alert_id,)).fetchall()]


def ev_sev(db, tid):
    return [r['severity'] for r in db.execute(
        'SELECT ne.severity FROM threat_event_link l JOIN normalized_event ne ON ne.event_id = l.event_id '
        'AND ne.event_time = l.event_time WHERE l.threat_id = %s ORDER BY l.event_id', (tid,)).fetchall()]


# ───────── 동시성 ─────────

def test_two_admins_approve_same_request(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad1, _ = as_role(app, mk_user, 'ADMIN')
    ad2, _ = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid, to='HIGH').json['override_id']
    codes = race(lambda: approve(ad1, oid), lambda: approve(ad2, oid))
    assert sorted(codes) == [200, 409]
    a = alert_of(db, tid)
    assert sev_hist(db, a['alert_id']) == [('LOW', 'HIGH')]                      # 경보 이력은 한 번만
    assert db.execute('SELECT severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()['severity'] == 'HIGH'
    assert db.execute('SELECT status FROM severity_override WHERE override_id = %s', (oid,)).fetchone()['status'] == 'APPROVED'
    assert db.execute("SELECT count(*) AS n FROM admin_audit_log WHERE target_table = 'severity_override' "
                      "AND target_id = %s AND action = 'APPROVE'", (str(oid),)).fetchone()['n'] == 1


def test_approve_races_cancel(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    for _ in range(4):
        cur_sev = db.execute('SELECT severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()['severity']
        to = next(s for s in ('HIGH', 'MEDIUM', 'CRITICAL', 'LOW') if s != cur_sev)
        oid = req(an, tid, to=to).json['override_id']
        ca, cc = race(lambda: approve(ad, oid), lambda: an.post(f'{O}/{oid}/cancel', json={}))
        assert sorted((ca, cc)) == [200, 409]                                     # 둘 중 하나만 성공
        status = db.execute('SELECT status FROM severity_override WHERE override_id = %s', (oid,)).fetchone()['status']
        now_sev = db.execute('SELECT severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()['severity']
        a = alert_of(db, tid)
        if ca == 200:
            assert status == 'APPROVED' and now_sev == to and a['severity'] == to
        else:
            assert status == 'CANCELED' and now_sev == cur_sev and a['severity'] == cur_sev
        assert db.execute("SELECT count(*) AS n FROM severity_override WHERE threat_id = %s AND status = 'PENDING'",
                          (tid,)).fetchone()['n'] == 0


def test_concurrent_requests_one_pending(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    a1, _ = as_role(app, mk_user, 'ANALYST')
    a2, _ = as_role(app, mk_user, 'ADMIN')
    assert sorted(race(lambda: req(a1, tid, to='HIGH'), lambda: req(a2, tid, to='CRITICAL'))) == [201, 409]
    assert db.execute("SELECT count(*) AS n FROM severity_override WHERE threat_id = %s AND status = 'PENDING'",
                      (tid,)).fetchone()['n'] == 1


# ───────── 하향 · 정책 ─────────

def test_downgrade_below_policy_keeps_alert(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt, severity='LOW')
    tid = t['threat_id']
    before = ev_sev(db, tid)
    a0 = alert_of(db, tid)
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid, to='INFO').json['override_id']                  # INFO = 정책상 경보 없음
    assert approve(ad, oid, comment='정상 점검').status_code == 200
    a = alert_of(db, tid)
    assert a['alert_id'] == a0['alert_id'] and a['severity'] == 'INFO' and a['status'] == 'NEW'
    assert db.execute('SELECT count(*) AS n FROM alert WHERE threat_id = %s', (tid,)).fetchone()['n'] == 1
    assert sev_hist(db, a['alert_id']) == [('LOW', 'INFO')]
    row = db.execute('SELECT severity, original_severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()
    assert (row['severity'], row['original_severity']) == ('INFO', 'LOW')
    assert ev_sev(db, tid) == before                                    # normalized_event 불변
    item = ad.get('/api/alerts?size=200').json['content']
    assert next(x for x in item if x['alert_id'] == a['alert_id'])['severity'] == 'INFO'


@pytest.mark.parametrize('mode', ['NONE', 'THRESHOLD'])
def test_upgrade_without_policy_match_creates_no_alert(env, clean, policy, db, cfg, tgt, app, mk_user, mode):
    tid = make_threat(db, cfg, tgt, severity='INFO')['threat_id']
    if mode == 'NONE':
        db.execute("UPDATE alert_policy SET alert_mode = 'NONE' WHERE severity = 'HIGH'")
    else:
        db.execute("UPDATE alert_policy SET alert_mode = 'THRESHOLD', threshold_count = 100, threshold_window_sec = 60 "
                   "WHERE severity = 'HIGH'")
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid, to='HIGH').json['override_id']
    r = approve(ad, oid)
    assert r.status_code == 200 and r.json['status'] == 'APPROVED'
    assert alert_of(db, tid) is None
    assert db.execute('SELECT severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()['severity'] == 'HIGH'


def test_upgrade_alert_title_masks_account(env, clean, policy, db, cfg, tgt, app, mk_user):
    t, ip, secret = make_custom(db, cfg, tgt, 'ssh_auth_failed', 'USER_ACCOUNT', severity='INFO')
    tid = t['threat_id']
    assert alert_of(db, tid) is None
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    assert approve(ad, req(an, tid, to='HIGH').json['override_id']).status_code == 200
    a = alert_of(db, tid)
    assert secret not in a['title'] and '계정 기준' in a['title']
    vw, _ = as_role(app, mk_user, 'VIEWER')
    assert secret not in vw.get('/api/alerts?size=200').text


# ───────── 로그인 실패 계열 가림 (목록 · 상세 · 연관 · 요약) ─────────

def make_custom(db, cfg, tgt, etype, group_by, severity='LOW'):
    ip, secret = uniq_ip(), 'Pw-' + uid()
    rid = mk_rule(db, method='CONDITION', event_type=etype, group_by=group_by, severity=severity)
    ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account='alice', host_name='h1',
       event_time=datetime.now(UTC) - timedelta(hours=1))
    ev(db, tgt, event_type=etype, source_ip=ip, user_account=secret, host_name='h1')
    assert detect.run_once(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    return t, ip, secret


@pytest.mark.parametrize('group_by', ['SOURCE_IP', 'USER_ACCOUNT'])
@pytest.mark.parametrize('etype', sorted(MASK_USER_EVENT_TYPES))
def test_viewer_never_sees_account_for_login_failures(env, clean, policy, db, cfg, tgt, app, mk_user, etype, group_by):
    t, ip, secret = make_custom(db, cfg, tgt, etype, group_by)
    tid = t['threat_id']
    secret2 = 'Pw-' + uid()                                              # 같은 IP 의 다른 로그인 실패 (연관 이벤트용)
    ev(db, tgt, event_type='ssh_invalid_user', source_ip=ip, user_account=secret2, host_name='h1')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    an, _ = as_role(app, mk_user, 'ANALYST')
    today = f'{datetime.now(KST):%Y-%m-%d}'
    outs = {
        'list': vw.get(f'/api/analysis/threats?from={today}&to={today}&size=200'),
        'detail': vw.get(f'/api/analysis/threats/{tid}'),
        'related': vw.get(f'/api/analysis/threats/{tid}/related?by=ip&size=200'),
        'threats': vw.get('/api/threats?size=200'),
        'threat_detail': vw.get(f'/api/threats/{tid}'),
        'alerts': vw.get('/api/alerts?size=200'),
    }
    for name, r in outs.items():
        assert r.status_code == 200, name
        assert secret not in r.text and secret2 not in r.text, name
    s = outs['detail'].json['summary']
    assert len(s) == 3 and secret not in ''.join(s)
    item = next(x for x in outs['list'].json['content'] if x['threat_id'] == tid)
    assert item['user_account'] is None and item['user_masked'] is True
    if group_by == 'USER_ACCOUNT':
        assert item['group_key'] is None and item['group_key_masked'] is True
    rel = outs['related'].json['content']
    assert {x['user_account'] for x in rel} == {None, 'alice'}            # 성공 로그인 계정만 보임
    assert vw.get(f'/api/analysis/threats/{tid}/related?by=user').status_code == 403
    # 분석가는 원본 값을 본다
    d = an.get(f'/api/analysis/threats/{tid}')
    assert secret in d.json['summary'][0] and d.json['threat']['user_account'] == secret
    assert secret2 in an.get(f'/api/analysis/threats/{tid}/related?by=ip&size=200').text


def test_viewer_summary_generated_on_first_view_is_masked(env, clean, policy, db, cfg, tgt, app, mk_user):
    t, ip, secret = make_custom(db, cfg, tgt, 'ssh_auth_failed', 'SOURCE_IP')
    tid = t['threat_id']
    db.execute("UPDATE threat_event SET flow_summary = NULL, summary_generated_at = NULL, "
               "evidence = evidence - 'summary_viewer' WHERE threat_id = %s", (tid,))
    vw, _ = as_role(app, mk_user, 'VIEWER')                              # VIEWER 가 처음 연다
    r = vw.get(f'/api/analysis/threats/{tid}')
    assert r.status_code == 200 and len(r.json['summary']) == 3 and secret not in r.text
    row = db.execute('SELECT flow_summary, evidence FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()
    assert secret in row['flow_summary'] and secret not in json.dumps(row['evidence']['summary_viewer'])
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert secret in an.get(f'/api/analysis/threats/{tid}').json['summary'][0]


def test_viewer_summary_null_when_masked_variant_missing(env, clean, policy, db, cfg, tgt, app, mk_user):
    t, ip, secret = make_custom(db, cfg, tgt, 'ssh_auth_failed', 'SOURCE_IP')
    tid = t['threat_id']
    db.execute("UPDATE threat_event SET evidence = evidence - 'summary_viewer' WHERE threat_id = %s", (tid,))
    vw, _ = as_role(app, mk_user, 'VIEWER')
    r = vw.get(f'/api/analysis/threats/{tid}')
    assert r.status_code == 200 and r.json['summary'] is None and secret not in r.text   # fail-closed


def test_summary_not_regenerated_after_detail_views(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt)
    tid = t['threat_id']
    first = db.execute('SELECT flow_summary, summary_generated_at, evidence FROM threat_event WHERE threat_id = %s',
                       (tid,)).fetchone()
    ev(db, tgt, source_ip=str(t['source_ip']), user_account='x', host_name='h1')   # 맥락이 바뀌어도
    an, _ = as_role(app, mk_user, 'ANALYST')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    an.get(f'/api/analysis/threats/{tid}')
    vw.get(f'/api/analysis/threats/{tid}')
    again = db.execute('SELECT flow_summary, summary_generated_at, evidence FROM threat_event WHERE threat_id = %s',
                       (tid,)).fetchone()
    assert (again['flow_summary'], again['summary_generated_at']) == (first['flow_summary'], first['summary_generated_at'])
    assert again['evidence']['summary_viewer'] == first['evidence']['summary_viewer']


# ───────── 연관 범위 경계 ─────────

@pytest.fixture
def window_hours(db):
    old = setting('analysis.related_window_hours')

    def set_(h):
        db.execute("UPDATE system_setting SET setting_value = %s WHERE setting_key = 'analysis.related_window_hours'",
                   (str(h),))
        settings.clear_cache()
    yield set_
    db.execute("UPDATE system_setting SET setting_value = %s WHERE setting_key = 'analysis.related_window_hours'", (str(old),))
    settings.clear_cache()


def test_related_window_boundaries(env, clean, policy, window_hours, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt, context=False)
    tid, ip, secret = t['threat_id'], str(t['source_ip']), t['user_account']
    t0 = t['last_event_time']
    assert t['first_event_time'] == t0
    window_hours(1)
    h, s = timedelta(hours=1), timedelta(seconds=2)
    inside = [ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account=secret, event_time=x)
              for x in (t0 + h, t0 - h, t0 + timedelta(minutes=10))]          # 경계 값 포함
    outside = [ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account=secret, event_time=x)
               for x in (t0 + h + s, t0 - h - s)]
    an, _ = as_role(app, mk_user, 'ANALYST')
    ids = lambda by: {x['event_id'] for x in an.get(f'/api/analysis/threats/{tid}/related?by={by}&size=200').json['content']}  # noqa: E731
    for by in ('ip', 'user'):
        got = ids(by)
        assert set(inside) <= got and not (set(outside) & got), by
        assert an.get(f'/api/analysis/threats/{tid}/related?by={by}').json['total'] == len(inside) + 1   # + 위협 이벤트
    # 요약 2줄도 같은 범위 (위협에 연결된 이벤트는 제외)
    db.execute("UPDATE threat_event SET flow_summary = NULL, summary_generated_at = NULL WHERE threat_id = %s", (tid,))
    name = db.execute("SELECT name FROM event_type WHERE event_type_code = 'ssh_login_success'").fetchone()['name']
    assert f'{name} {len(inside)}건' in an.get(f'/api/analysis/threats/{tid}').json['summary'][1]
    # 설정을 키우면 범위가 넓어진다
    window_hours(6)
    assert set(outside) <= ids('ip')


# ───────── 페이징 · 검증 · 인증 ─────────

def test_list_period_and_paging_validation(logged):
    c, _ = logged
    today = f'{datetime.now(KST):%Y-%m-%d}'
    base = f'/api/analysis/threats?from={today}&to={today}'
    days = int(setting('ui.raw_search_max_days'))
    old = f'{datetime.now(KST) - timedelta(days=days + 2):%Y-%m-%d}'
    for q in ('', f'?from={today}', f'?to={today}', '?from=garbage&to=garbage', f'?from={old}&to={today}'):
        assert c.get('/api/analysis/threats' + q).status_code == 400, q
    for q in ('page=abc', 'size=abc', 'page=1.5', 'page=1000000&size=200', 'severity=BOGUS'):
        assert c.get(f'{base}&{q}').status_code == 400, q
    assert c.get(f'{base}&page=-2&size=0').status_code == 200
    r = c.get(f'{base}&page=-2&size=9999').json
    assert (r['page'], r['size']) == (0, 200)


def test_overrides_and_related_paging_validation(env, clean, policy, db, cfg, tgt, logged):
    c, _ = logged
    tid = make_threat(db, cfg, tgt)['threat_id']
    for q in ('page=abc', 'size=abc', 'page=1000000&size=200', 'status=bogus', 'status=pending'):
        assert c.get(f'{O}?{q}').status_code == 400, q
    for q in ('size=abc', 'page=abc', 'page=1000000&size=200'):
        assert c.get(f'/api/analysis/threats/{tid}/related?by=ip&{q}').status_code == 400, q
    assert c.get(f'/api/analysis/threats/{tid}/related?by=').status_code == 200            # 기본 ip
    assert c.get(f'/api/analysis/threats/{tid}/related?by=ip&size=9999').json['size'] == 200
    assert c.get(f'{O}?size=9999').json['size'] == 200


def test_override_input_validation(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    url = f'/api/analysis/threats/{tid}/overrides'
    bad = [{}, {'reason': 'x'}, {'to_severity': 'HIGH'}, {'to_severity': 'high', 'reason': 'x'},
           {'to_severity': 123, 'reason': 'x'}, {'to_severity': ['HIGH'], 'reason': 'x'},
           {'to_severity': 'HIGH', 'reason': 123}, {'to_severity': 'HIGH', 'reason': ['x']},
           {'to_severity': 'HIGH', 'reason': ''}]
    for b in bad:
        assert an.post(url, json=b).status_code == 400, b
    assert an.post(url, json=[1]).status_code == 400
    assert an.post(url).status_code in (400, 415)
    assert db.execute('SELECT count(*) AS n FROM severity_override WHERE threat_id = %s', (tid,)).fetchone()['n'] == 0
    r = an.post(url, json={'to_severity': 'HIGH', 'reason': '  앞뒤 공백  '})
    assert r.status_code == 201 and r.json['reason'] == '앞뒤 공백'
    oid = r.json['override_id']
    n = int(setting('analysis.override_comment_max'))
    for action in ('approve', 'reject'):
        assert ad.post(f'{O}/{oid}/{action}', json={'comment': 'x' * (n + 1)}).status_code == 400
        assert ad.post(f'{O}/{oid}/{action}', json={'comment': 123}).status_code == 400
    assert db.execute('SELECT status FROM severity_override WHERE override_id = %s', (oid,)).fetchone()['status'] == 'PENDING'
    assert db.execute('SELECT severity FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()['severity'] == 'LOW'
    r = ad.post(f'{O}/{oid}/approve', json={'comment': 'x' * n})
    assert r.status_code == 200 and len(r.json['process_comment']) == n


def test_viewer_cannot_cancel_and_unknown_ids(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    oid = req(an, tid).json['override_id']
    assert vw.post(f'{O}/{oid}/cancel', json={}).status_code == 403
    assert ad.post(f'{O}/{oid}/cancel', json={}).status_code == 403          # 요청자가 아님 (ADMIN 도)
    for act in ('approve', 'reject', 'cancel'):
        assert ad.post(f'{O}/999999999/{act}', json={}).status_code == 404
    an.post(f'{O}/{oid}/cancel', json={})
    assert ad.post(f'{O}/{oid}/reject', json={}).status_code == 409           # 취소된 요청은 처리 불가
    assert db.execute('SELECT processed_by FROM severity_override WHERE override_id = %s', (oid,)).fetchone()['processed_by'] is None


def test_analysis_requires_login(client):
    for method, path in [('get', '/api/analysis/threats?from=2026-11-01&to=2026-11-02'), ('get', '/api/analysis/threats/1'),
                         ('get', '/api/analysis/threats/1/related'), ('get', O), ('post', '/api/analysis/threats/1/overrides'),
                         ('post', f'{O}/1/approve'), ('post', f'{O}/1/reject'), ('post', f'{O}/1/cancel')]:
        assert getattr(client, method)(path, json={}) .status_code == 401, path

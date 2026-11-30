"""영역 4 보안점검 반영: 요약 생성 격리 · 집계 상한 · VIEWER 가림(재정의 · 경보 이력) · 계정 가림 공용 판정 ·
조회 시간 상한 · 판정 줄 읽을 때 생성 · 계정 기준 맥락 가림."""
import pytest

from conftest import uniq_ip
from database.db import connect
from detectsupport import cur, env, ev, mk_rule, override, threats_of, alert_of  # noqa: F401
from services import detect, summary
from test_analysis import as_role, clean, make_threat, policy, req, tgt  # noqa: F401


def get_row(db, tid):
    return db.execute('SELECT * FROM threat_event WHERE threat_id = %s', (tid,)).fetchone()


# ───────── 1. 요약 생성 격리 · 시간 상한 · 집계 상한 ─────────

def test_summary_failure_does_not_break_detection(env, clean, policy, db, cfg, tgt, app, mk_user, monkeypatch):
    def boom(conn, threat_id):
        conn.execute('SELECT 1/0')
    monkeypatch.setattr(summary, 'fill', boom)
    t = make_threat(db, cfg, tgt)                       # 탐지 · 경보는 그대로 만들어진다
    assert t['flow_summary'] is None and alert_of(db, t['threat_id']) is not None
    monkeypatch.undo()
    an, _ = as_role(app, mk_user, 'ANALYST')
    s = an.get(f"/api/analysis/threats/{t['threat_id']}").json['summary']   # 상세를 열 때 다시 시도
    assert len(s) == 3 and get_row(db, t['threat_id'])['flow_summary'] is not None


def test_summary_timeout_caught_and_setting_restored(env, clean, policy, db, cfg, tgt, override, monkeypatch):
    t = make_threat(db, cfg, tgt)
    db.execute('UPDATE threat_event SET flow_summary = NULL WHERE threat_id = %s', (t['threat_id'],))
    override('analysis.summary_timeout_ms', 50)
    monkeypatch.setattr(summary, 'fill', lambda conn, tid: conn.execute('SELECT pg_sleep(0.3)'))
    c = connect(cfg)
    try:
        c.execute("SET LOCAL statement_timeout = '7s'")
        summary.fill_safe(c, t['threat_id'])            # QueryCanceled → 경고만
        assert c.execute("SELECT current_setting('statement_timeout') AS v").fetchone()['v'] == '7s'
        assert c.execute('SELECT 1 AS ok').fetchone()['ok'] == 1   # 바깥 트랜잭션은 살아 있다
    finally:
        c.rollback()
        c.close()


def test_context_aggregation_capped(env, clean, policy, db, cfg, tgt, override):
    override('analysis.summary_scan_max', 2)
    ip = uniq_ip()
    for _ in range(3):
        ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account='alice', host_name='h1')
    t = make_threat(db, cfg, tgt, ip=ip, context=False)
    line2 = t['flow_summary'].split('\n')[1]
    assert '2건' in line2 and '2건 이상' in line2 and '3건' not in line2


# ───────── 2. VIEWER: 재정의 사유 · 의견 · 로그인 ID, 경보 이력 SEVERITY 의견 ─────────

def test_viewer_masks_override_text_and_actors(env, clean, policy, db, cfg, tgt, app, mk_user):
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, analyst = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    oid = req(an, tid, reason='비밀 사유').json['override_id']
    assert ad.post(f'/api/analysis/overrides/{oid}/approve', json={'comment': '비밀 의견'}).status_code == 200

    def item(c):
        return next(x for x in c.get('/api/analysis/overrides?status=ALL&size=200').json['content']
                    if x['override_id'] == oid)
    v, a = item(vw), item(an)
    assert (v['reason'], v['process_comment'], v['requested_by'], v['processed_by']) == (None, None, None, None)
    assert v['reason_masked'] and v['comment_masked'] and v['actor_masked']
    assert a['reason'] == '비밀 사유' and a['process_comment'] == '비밀 의견' and a['requested_by'] == analyst['login_id']
    assert not (a['reason_masked'] or a['comment_masked'] or a['actor_masked'])
    d = vw.get(f'/api/analysis/threats/{tid}').json['overrides'][0]
    assert d['reason'] is None and d['requested_by'] is None and '비밀' not in str(d)

    alert_id = alert_of(db, tid)['alert_id']
    hv = vw.get(f'/api/alerts/{alert_id}/history').json
    ha = an.get(f'/api/alerts/{alert_id}/history').json
    sv = next(h for h in hv if h['action'] == 'SEVERITY')
    sa = next(h for h in ha if h['action'] == 'SEVERITY')
    assert sv['comment'] is None and sv['comment_masked'] is True
    assert sa['comment'] == '비밀 의견' and sa['comment_masked'] is False


# ───────── 3. 계정 가림 공용 판정 (fail-closed) ─────────

def _viewer_views(app, mk_user, tid, today):
    vw, _ = as_role(app, mk_user, 'VIEWER')
    lst = vw.get(f'/api/analysis/threats?from={today}&to={today}&size=200').json['content']
    item = next(x for x in lst if x['threat_id'] == tid)
    d = vw.get(f'/api/analysis/threats/{tid}').json
    return item, d


def _today():
    from datetime import datetime
    from services.common import KST
    return f'{datetime.now(KST):%Y-%m-%d}'


def test_account_mask_shared_and_fail_closed(env, clean, policy, db, cfg, tgt, app, mk_user):
    ip = uniq_ip()
    rid = mk_rule(db, method='CONDITION', event_type='ssh_login_success', group_by='SOURCE_IP', severity='LOW')
    ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account='bob', host_name='h1')
    assert detect.run_once(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    item, d = _viewer_views(app, mk_user, t['threat_id'], _today())
    assert item['user_account'] == 'bob' and d['threat']['user_account'] == 'bob' and 'bob' in d['summary'][0]

    # 연결 이벤트 중 하나라도 로그인 실패 계열이면 목록 · 상세 · 요약 모두 가린다
    e = ev(db, tgt, event_type='ssh_auth_failed', source_ip=ip, user_account='bob', host_name='h1')
    et = db.execute('SELECT event_time, raw_log_id FROM normalized_event WHERE event_id = %s', (e,)).fetchone()
    db.execute('INSERT INTO threat_event_link (threat_id, event_id, event_time, raw_log_id) VALUES (%s, %s, %s, %s)',
               (t['threat_id'], e, et['event_time'], et['raw_log_id']))
    db.execute("UPDATE threat_event SET flow_summary = NULL, evidence = evidence - 'summary_viewer' WHERE threat_id = %s",
               (t['threat_id'],))
    item, d = _viewer_views(app, mk_user, t['threat_id'], _today())
    assert item['user_account'] is None and item['user_masked'] is True
    assert d['threat']['user_account'] is None and 'bob' not in ''.join(d['summary'])


def test_account_masked_when_rule_type_null(env, clean, policy, db, cfg, tgt, app, mk_user):
    ip = uniq_ip()
    rid = mk_rule(db, method='CONDITION', event_type=None, group_by='SOURCE_IP', severity='LOW',
                  conditions=[{'field': 'event_type_code', 'op': 'eq', 'value': 'ssh_login_success'}])
    ev(db, tgt, event_type='ssh_login_success', source_ip=ip, user_account='carol', host_name='h1')
    assert detect.run_once(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    item, d = _viewer_views(app, mk_user, t['threat_id'], _today())
    assert item['user_account'] is None and d['threat']['user_account'] is None and 'carol' not in ''.join(d['summary'])


# ───────── 4. 조회 시간 상한 ─────────

def test_detail_and_related_use_time_limit(env, clean, policy, db, cfg, tgt, app, mk_user, monkeypatch):
    import routes.analysis as ra
    calls = []
    real = ra.limit_time
    monkeypatch.setattr(ra, 'limit_time', lambda conn: (calls.append(1), real(conn)))
    tid = make_threat(db, cfg, tgt)['threat_id']
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert an.get(f'/api/analysis/threats/{tid}').status_code == 200
    assert an.get(f'/api/analysis/threats/{tid}/related?by=ip').status_code == 200
    assert len(calls) == 2


# ───────── 5. 판정 줄은 지금 값 ─────────

def test_verdict_line_reflects_current_state(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt, severity='INFO')
    stored = t['flow_summary']
    an, _ = as_role(app, mk_user, 'ANALYST')
    ad, _ = as_role(app, mk_user, 'ADMIN')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    assert '경보 없음' in an.get(f"/api/analysis/threats/{t['threat_id']}").json['summary'][2]
    oid = req(an, t['threat_id'], to='HIGH').json['override_id']
    ad.post(f'/api/analysis/overrides/{oid}/approve', json={})
    alert_no = alert_of(db, t['threat_id'])['alert_no']
    for c in (an, vw):
        line3 = c.get(f"/api/analysis/threats/{t['threat_id']}").json['summary'][2]
        assert 'HIGH' in line3 and alert_no in line3
    assert get_row(db, t['threat_id'])['flow_summary'] == stored   # 1–2줄은 다시 만들지 않는다


# ───────── 6. VIEWER: 계정 기준 맥락 가림 ─────────

def test_viewer_account_based_context_hidden(env, clean, policy, db, cfg, tgt, app, mk_user):
    t = make_threat(db, cfg, tgt, ip=None)
    an, _ = as_role(app, mk_user, 'ANALYST')
    vw, _ = as_role(app, mk_user, 'VIEWER')
    assert '같은 계정' in an.get(f"/api/analysis/threats/{t['threat_id']}").json['summary'][1]
    assert vw.get(f"/api/analysis/threats/{t['threat_id']}").json['summary'][1] == summary.VIEWER_ACCOUNT_CONTEXT

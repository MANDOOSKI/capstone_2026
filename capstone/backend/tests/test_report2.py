"""영역 7 보고서 보강 테스트 (test_report.py 의 빈 곳): 미리 보기 = CSV = 대시보드 · 다시 생성 · CSV 수식 주입(모든 시작 문자) ·
Content-Disposition · max_rows · 월간 대량 · 다운로드 권한(IDOR) · 글꼴 오류 · 항목 · 날짜 타입 혼동 · 감사 · 동시/시간 상한."""
import csv
import io
import re
import threading
import time as _time
from datetime import datetime, time, timedelta

import pytest

import run
from conftest import do_login, mk_target, setting
from database.db import connect
from detectsupport import cur, mk_rule, override, uid  # noqa: F401
from logsupport import mk_event, mk_raw
from services import dashboard, report
from services.common import KST, now_utc
from test_dashboard2 import mk_threat
from test_report import as_role, needs_table

pytestmark = needs_table
HOUR = timedelta(hours=1)
FORMULA = ('=', '+', '-', '@', '\t', '\r', '\n', '\uff1d', '\uff0b', '\uff0d', '\uff20')


@pytest.fixture(autouse=True)
def _fresh(db, override):
    db.execute('DELETE FROM stat_hour_state')      # 다른 테스트가 남긴 집계 이력 없이 전부 원본으로 센다 (siren_test 전용)
    override('report.max_live_hours', 100000)      # siren_test 는 시간별 집계가 없어 전부 원본 — 보고서 실시간 시간 상한(48) 해제
    override('report.preview_cache_sec', 0)        # 데이터를 바꾼 뒤 바로 다시 읽는 테스트용
    dashboard.clear_cache()
    report.clear_cache()
    yield
    dashboard.clear_cache()
    report.clear_cache()


def day(n):
    """n 일 전 KST 하루 (날짜, 시작 시각, 끝 시각)."""
    d = datetime.now(KST).date() - timedelta(days=n)
    s = datetime.combine(d, time.min, KST)
    return d, s, s + timedelta(days=1)


def parse_csv(content):
    text = content.decode('utf-8-sig')
    rows = list(csv.reader(io.StringIO(text)))
    i = rows.index(['항목', '구분', '값'])
    return rows[:i - 1], rows[i + 1:]


def post(c, **kw):
    body = {'period_type': 'DAILY', 'items': ['EVENT_STATS'], 'format': 'CSV'} | kw
    return c.post('/api/reports', json=body)


def audit_rows(db, rid):
    return db.execute("SELECT * FROM admin_audit_log WHERE target_table = 'report' AND target_id = %s ORDER BY audit_id",
                      (str(rid),)).fetchall()


def new_events(db, t, at, spec):
    for etype, sev in spec:
        mk_event(db, t, mk_raw(db, t, 'r ' + uid(), received_at=at), event_type=etype, event_time=at, severity=sev)


# ───────── 미리 보기 = CSV = 대시보드 ─────────

def test_preview_equals_csv_and_dashboard(cur, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    d, start, end = day(3)
    at = start + 12 * HOUR
    t = mk_target(db, active=False)
    new_events(db, t, at, [('ssh_auth_failed', 'HIGH'), ('ssh_auth_failed', 'HIGH'), ('ssh_auth_failed', 'LOW'),
                           ('ssh_login_success', None), ('ssh_login_success', 'CRITICAL')])
    rid = mk_rule(db, method='CONDITION')
    for ip, n, sev in (('198.18.210.1', 3, 'HIGH'), ('198.18.210.2', 2, 'LOW')):
        for _ in range(n):
            mk_threat(db, rid, ip, severity=sev, detected=at)
    items = ','.join(report.ITEMS)
    pv = an.get(f'/api/reports/preview?period_type=DAILY&date={d}&items={items}')
    assert pv.status_code == 200, pv.json
    sec = pv.json['sections']
    assert pv.json['in_progress'] is False and 'items' not in pv.json
    got = post(an, date=d.isoformat(), items=list(report.ITEMS))
    assert got.status_code == 200
    _, body = parse_csv(got.data)
    exp = [[report._cell(str(x)) if not isinstance(x, int) else str(x) for x in r] for r in report.rows(pv.json)]
    assert sorted(body) == sorted(exp)                                          # (JSON 은 키 순서가 달라 정렬해서 비교)
    c = connect(app.config)
    try:
        sp = dashboard.split(c, start, end)
        by_sev, by_bucket, by_type = dashboard.event_counts(c, start, dashboard.HOUR, sp)
        assert sec['EVENT_STATS']['by_severity'] == by_sev and sec['EVENT_STATS']['total'] == sum(by_bucket.values())
        assert sec['ATTACK_TYPES'] == dashboard.attack_counts(c, by_type, 1000)
        assert sec['TOP_IPS'] == [dict(x) for x in dashboard.top_source_ips(c, start, end, 10)]
        assert sec['SEVERITY_THREATS'] == dashboard.threat_severity_counts(c, start, end)
        assert {x['source_ip']: x['count'] for x in sec['TOP_IPS']}.get('198.18.210.1') in (3, None)
    finally:
        c.close()
    ev = sec['EVENT_STATS']
    assert ev['by_severity']['HIGH'] >= 2 and ev['by_severity']['CRITICAL'] >= 1 and len(ev['series']) == 24
    assert sum(p['count'] for p in ev['series']) == ev['total']
    assert sum(ev['by_severity'].values()) <= ev['total']                        # 등급 없음은 전체에만


# ───────── 다시 생성 · 삭제된 대상 · 규칙 ─────────

def test_redownload_after_changes(cur, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    d, start, _ = day(3)
    t = mk_target(db, active=False)
    new_events(db, t, start + 5 * HOUR, [('ssh_auth_failed', 'LOW')])
    rid = mk_rule(db, method='CONDITION')
    mk_threat(db, rid, '198.18.211.1', detected=start + 5 * HOUR)
    r = post(an, date=d.isoformat(), items=['EVENT_STATS', 'TARGET_LOG_STATS', 'TOP_IPS'])
    assert r.status_code == 200
    head, body = parse_csv(r.data)
    total1 = int(next(x for x in body if x[:2] == ['이벤트 통계', '전체'])[2])
    assert any(x[1] == t['name'] and x[2] == '1' for x in body) and not any(h[0] == '비고' for h in head)
    new_events(db, t, start + 6 * HOUR, [('ssh_auth_failed', 'LOW')])            # 데이터가 바뀜
    rep_id = an.get('/api/reports?size=1').json['content'][0]['report_id']
    h2, b2 = parse_csv(an.get(f'/api/reports/{rep_id}/download').data)
    assert int(next(x for x in b2 if x[:2] == ['이벤트 통계', '전체'])[2]) == total1 + 1
    assert any(x[1] == t['name'] and x[2] == '2' for x in b2)
    assert any(x[0] == '비고' and x[1].startswith('다시 생성한 보고서') for x in h2)
    # 수집 대상 삭제 · 규칙 삭제 뒤에도 다시 만들어진다 (삭제된 대상은 목록에서 빠짐, 위협 집계는 규칙과 무관)
    db.execute('UPDATE collect_target SET deleted_at = now() WHERE target_id = %s', (t['target_id'],))
    db.execute('UPDATE detection_rule SET deleted_at = now() WHERE rule_id = %s', (rid,))
    r3 = an.get(f'/api/reports/{rep_id}/download')
    assert r3.status_code == 200
    _, b3 = parse_csv(r3.data)
    assert not any(x[1] == t['name'] for x in b3) and any(x[1] == '198.18.211.1' and x[2] == '1' for x in b3)
    # 허용 목록이 바뀌었거나 손상된 저장 조건은 500 이 아니라 400
    for bad in ('["NOPE"]', '[]', '{"a": 1}', '[1]'):
        db.execute('UPDATE report SET items = %s::jsonb WHERE report_id = %s', (bad, rep_id))
        assert an.get(f'/api/reports/{rep_id}/download').status_code == 400, bad


# ───────── CSV 수식 주입 ─────────

def test_csv_escape_from_malicious_names(cur, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    d, start, _ = day(3)
    at = start + 3 * HOUR
    names = {ch: f'{ch}cmd|x{uid()}' for ch in FORMULA}
    names['crlf'] = 'ok' + uid() + '\r\nSet-Cookie: x=1'
    names['sp='] = '  =cmd' + uid()                                  # 앞 공백 뒤 수식 문자
    names['nl='] = '\n=cmd' + uid()
    targets = {}
    for k, n in names.items():
        t = mk_target(db, active=False)
        db.execute('UPDATE collect_target SET name = %s WHERE target_id = %s', (n, t['target_id']))
        mk_raw(db, t, 'r ' + uid(), received_at=at)
        targets[k] = t
    atk = {ch: f'{ch}atk{uid()}' for ch in FORMULA}
    codes = []
    try:
        t = targets['=']
        for ch, a in atk.items():
            code = 'zt_' + uid()
            codes.append(code)
            db.execute("INSERT INTO event_type (event_type_code, name, log_type_code, attack_type, default_severity) "
                       "VALUES (%s, %s, 'AUTH', %s, 'LOW')", (code, a, a))
            new_events(db, t, at, [(code, 'LOW')])
        for fmt in ('CSV',):
            r = post(an, date=d.isoformat(), items=['TARGET_LOG_STATS', 'ATTACK_TYPES'], format=fmt)
            assert r.status_code == 200
            head, body = parse_csv(r.data)
            cells = {c for row in body for c in row}
            for ch, n in names.items():
                if ch != 'crlf':
                    assert "'" + n in cells and n not in cells, repr(ch)
            for ch, a in atk.items():
                assert "'" + a in cells and a not in cells, repr(ch)
            # 어떤 칸도 수식 시작 문자로 시작하지 않는다
            assert not [c for row in head + body for c in row if c.lstrip().startswith(FORMULA)]
            assert not [h for h in r.headers.keys() if h.lower() == 'set-cookie']      # 이름이 헤더로 새지 않음
        p = post(an, date=d.isoformat(), items=['TARGET_LOG_STATS', 'ATTACK_TYPES'], format='PDF')
        assert p.status_code == 200 and p.data.startswith(b'%PDF')                       # 이상한 이름으로도 PDF 생성
    finally:
        db.execute('UPDATE collect_target SET deleted_at = now() WHERE target_id = ANY(%s)', ([x['target_id'] for x in targets.values()],))
        db.execute('DELETE FROM normalized_event WHERE event_type_code = ANY(%s)', (codes,))
        db.execute('DELETE FROM event_type WHERE event_type_code = ANY(%s)', (codes,))


def test_pdf_with_exotic_names(cur, db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    d, start, _ = day(3)
    ids = []
    for n in ('😀 emoji ', 'x' * 80, 'עברית ‮ rtl ', '한글 이름 ' + '가' * 40):
        t = mk_target(db, active=False)
        ids.append(t['target_id'])
        db.execute('UPDATE collect_target SET name = %s WHERE target_id = %s', (n + uid(), t['target_id']))
    try:
        p = post(an, date=d.isoformat(), items=['TARGET_LOG_STATS'], format='PDF')
        assert p.status_code == 200 and p.data.startswith(b'%PDF')
    finally:
        db.execute('UPDATE collect_target SET deleted_at = now() WHERE target_id = ANY(%s)', (ids,))


# ───────── 헤더 ─────────

@pytest.mark.parametrize('ptype', ['DAILY', 'WEEKLY', 'MONTHLY'])
@pytest.mark.parametrize('fmt', ['CSV', 'PDF'])
@pytest.mark.parametrize('items', [['EVENT_STATS'], ['TOP_IPS'], ['EVENT_STATS', 'TOP_IPS']])
def test_content_disposition_format(app, mk_user, ptype, fmt, items):
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = post(an, period_type=ptype, items=items, format=fmt)
    assert r.status_code == 200
    cd = r.headers['Content-Disposition']
    m = re.fullmatch(r'attachment; filename="([ -~]+)"; filename\*=UTF-8\'\'([A-Za-z0-9%._-]+)', cd)
    assert m, cd
    assert m.group(1) == m.group(2) and m.group(1).startswith('siren_report_') and m.group(1).endswith('.' + fmt.lower())
    assert '"' not in m.group(1) and not re.search(r'[\r\n;]', m.group(1))
    assert r.headers['Cache-Control'] == 'no-store'
    assert r.mimetype == ('application/pdf' if fmt == 'PDF' else 'text/csv')


# ───────── max_rows · 월간 대량 ─────────

def test_max_rows_cap(cur, db, app, mk_user, override):
    override('report.max_rows', 3)
    an, _ = as_role(app, mk_user, 'ANALYST')
    d, start, _ = day(3)
    at = start + 2 * HOUR
    for i in range(6):
        t = mk_target(db, active=False)
        for _ in range(i + 1):
            mk_raw(db, t, 'r ' + uid(), received_at=at)
    j = an.get(f'/api/reports/preview?period_type=DAILY&date={d}&items=TARGET_LOG_STATS,ATTACK_TYPES').json['sections']
    assert len(j['TARGET_LOG_STATS']) == 3 and len(j['ATTACK_TYPES']) <= 3
    counts = [x['count'] for x in j['TARGET_LOG_STATS']]
    assert counts == sorted(counts, reverse=True) and counts[0] >= 6          # 상위부터 자른다
    _, body = parse_csv(post(an, date=d.isoformat(), items=['TARGET_LOG_STATS']).data)
    assert len([x for x in body if x[0] == '수집 대상별 로그 수']) == 3


def test_monthly_with_many_targets_and_hourly_rows(db, app, mk_user):
    db.execute("INSERT INTO collect_target (name, ip_address, log_type_code, collect_method, syslog_protocol, syslog_port, "
               "is_active) SELECT 'zt-rep-' || i, '198.19.0.0'::inet + i, 'AUTH', 'SYSLOG', 'UDP', 514, false "
               "FROM generate_series(1, 1200) i")
    try:
        an, _ = as_role(app, mk_user, 'ANALYST')
        cap = int(setting('report.max_rows'))
        d = datetime.now(KST).date().replace(day=1) - timedelta(days=1)          # 지난달 (끝난 달)
        t0 = _time.monotonic()
        r = post(an, period_type='MONTHLY', date=d.isoformat(), items=list(report.ITEMS))
        assert r.status_code == 200 and _time.monotonic() - t0 < 30
        _, body = parse_csv(r.data)
        assert len([x for x in body if x[0] == '수집 대상별 로그 수']) == cap
        series = [x for x in body if x[0] == '이벤트 통계' and x[1].startswith('추이')]
        assert len(series) == d.day and all(re.fullmatch(r'추이 \d{4}-\d\d-\d\d', x[1]) for x in series)   # 일별 (시간별 행 아님)
        t0 = _time.monotonic()
        p = post(an, period_type='MONTHLY', date=d.isoformat(), items=list(report.ITEMS), format='PDF')
        assert p.status_code == 200 and p.data.startswith(b'%PDF') and _time.monotonic() - t0 < 30
    finally:
        db.execute("DELETE FROM collect_target WHERE name LIKE 'zt-rep-%'")


# ───────── 다운로드 권한 · 감사 ─────────

def test_download_by_other_analyst_and_audit_content(db, app, mk_user):
    a, ua = as_role(app, mk_user, 'ANALYST')
    b, ub = as_role(app, mk_user, 'ANALYST')
    ad, uadm = as_role(app, mk_user, 'ADMIN')
    r = post(a, period_type='WEEKLY', date='2026-11-25', items=['TOP_IPS', 'EVENT_STATS'])
    assert r.status_code == 200
    rid = a.get('/api/reports?size=1').json['content'][0]['report_id']
    # 다른 ANALYST 도 이력을 보고 내려받는다 (설계상 허용인지 확인 필요 — 보고서에 계정이 없고 집계 숫자뿐)
    assert any(x['report_id'] == rid and x['created_by'] == ua['login_id'] for x in b.get('/api/reports?size=200').json['content'])
    assert b.get(f'/api/reports/{rid}/download').status_code == 200
    assert ad.get(f'/api/reports/{rid}/download').status_code == 200
    rows = audit_rows(db, rid)
    assert [x['action'] for x in rows] == ['CREATE', 'DOWNLOAD', 'DOWNLOAD']
    assert [x['user_id'] for x in rows] == [ua['user_id'], ub['user_id'], uadm['user_id']]       # 내려받은 사람이 기록됨
    assert all(x['menu'] == '보고서 관리' and x['target_table'] == 'report' and x['before_value'] is None for x in rows)
    assert rows[0]['after_value'] == {'kind': 'COMBINED', 'items': ['EVENT_STATS', 'TOP_IPS'], 'file_format': 'CSV',
                                      'end_date': '2026-11-29', 'start_date': '2026-11-23', 'period_type': 'WEEKLY',
                                      'title': '종합 보고서 (주간 2026-11-23 ~ 2026-11-29)'}
    assert rows[1]['after_value'] == {'file_format': 'CSV'} and '다시 내려받기' in rows[1]['summary']
    assert rows[0]['summary'].startswith('보고서 생성: ') and '(CSV)' in rows[0]['summary']
    # 미리 보기 · 실패한 요청(400)은 이력 · 감사를 남기지 않는다
    n = db.execute('SELECT count(*) AS n FROM report').fetchone()['n']
    assert a.get('/api/reports/preview?period_type=DAILY&items=EVENT_STATS').status_code == 200
    assert post(a, items=['NOPE']).status_code == 400 and post(a, format='XLS').status_code == 400
    assert db.execute('SELECT count(*) AS n FROM report').fetchone()['n'] == n


def test_fail_row_and_audit_on_font_errors(db, app, mk_user, override):
    an, u = as_role(app, mk_user, 'ANALYST')
    ok = post(an, format='PDF')
    assert ok.status_code == 200
    rid = an.get('/api/reports?size=1').json['content'][0]['report_id']
    override('report.font_path', '/nonexistent/font.ttf')
    assert post(an).status_code == 200                                         # CSV 는 글꼴과 무관
    n = db.execute('SELECT count(*) AS n FROM report').fetchone()['n']
    r = post(an, format='PDF')
    assert r.status_code == 500
    fail = db.execute("SELECT * FROM report WHERE status = 'FAIL' ORDER BY report_id DESC LIMIT 1").fetchone()
    assert db.execute('SELECT count(*) AS n FROM report').fetchone()['n'] == n + 1 and fail['created_by'] == u['user_id']
    a = audit_rows(db, fail['report_id'])
    assert len(a) == 1 and a[0]['action'] == 'CREATE' and '실패' in a[0]['summary'] and 'error' in a[0]['after_value']
    assert 'Traceback' not in r.text and 'nonexistent' not in r.text and 'font.ttf' not in r.text   # 경로는 응답에 없다
    # 저장된 PDF 조건의 다시 내려받기도 글꼴이 없으면 500 + 실패 다운로드 감사 (이력 행은 늘지 않는다)
    d = an.get(f'/api/reports/{rid}/download')
    assert d.status_code == 500 and 'nonexistent' not in d.text
    rows = audit_rows(db, rid)
    assert [x['action'] for x in rows] == ['CREATE', 'DOWNLOAD'] and '실패' in rows[1]['summary'] and 'error' in rows[1]['after_value']
    assert db.execute('SELECT count(*) AS n FROM report').fetchone()['n'] == n + 1
    for bad in ('/etc/hostname', '/usr/share/fonts/../../etc/passwd', '/usr/share/fonts/opentype/noto/x.txt', ''):
        override('report.font_path', bad)
        r = post(an, format='PDF')
        assert r.status_code == 500 and 'etc' not in r.text and 'passwd' not in r.text, bad
    override('report.font_path', setting('report.font_path'))
    override('report.font_index', 99)                                          # 잘못된 면 번호
    r = post(an, format='PDF')
    assert r.status_code == 500 and 'Traceback' not in r.text
    assert db.execute("SELECT status FROM report ORDER BY report_id DESC LIMIT 1").fetchone()['status'] == 'FAIL'


def test_timeout_post_records_fail_503(db, app, mk_user, monkeypatch):
    import psycopg

    def slow(*a, **k):
        raise psycopg.errors.QueryCanceled('canceling statement due to statement timeout')
    monkeypatch.setattr(report, '_sections', slow)
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = post(an)
    assert r.status_code == 503 and '시간이 초과' in r.json['error']
    row = an.get('/api/reports?size=1').json['content'][0]
    assert row['status'] == 'FAIL'
    assert an.get(f"/api/reports/{row['report_id']}/download").status_code == 503


def second_session(app, user):
    """같은 사용자의 다른 로그인 세션 (한 세션의 요청은 세션 행 갱신으로 서로 기다리므로 동시 요청 시험에는 별도 세션이 필요)."""
    c = app.test_client()
    assert do_login(c, user).status_code == 200
    return c


def blocking_first_call(monkeypatch):
    """_sections 의 첫 호출만 gate 가 열릴 때까지 붙잡는다 (이후 호출은 그대로)."""
    gate, entered = threading.Event(), threading.Event()
    real, first = report._sections, []

    def slow(*x, **k):
        if not first:
            first.append(1)
            entered.set()
            gate.wait(90)
        return real(*x, **k)
    monkeypatch.setattr(report, '_sections', slow)
    return gate, entered, real


def last_id(c):
    return c.get('/api/reports?size=1').json['content'][0]['report_id']


def test_concurrency_limits_global_per_user_and_preview(db, app, mk_user, override, monkeypatch):
    override('report.max_concurrent', 1)
    a, ua = as_role(app, mk_user, 'ANALYST')
    a2 = second_session(app, ua)
    b, _ = as_role(app, mk_user, 'ANALYST')
    gate, entered, real = blocking_first_call(monkeypatch)
    res = {}
    t = threading.Thread(target=lambda: res.update(first=post(a, items=['SEVERITY_THREATS'])))
    t.start()
    assert entered.wait(10)
    n = db.execute('SELECT count(*) AS n FROM report').fetchone()['n']
    r = post(b, items=['SEVERITY_THREATS'])                                                                 # 파일 생성 전체 상한 1
    assert r.status_code == 429 and '잠시 후' in r.json['error']
    pv = 'period_type=DAILY&items=SEVERITY_THREATS'
    assert b.get('/api/reports/preview?' + pv).status_code == 200              # 미리 보기는 별도 상한
    assert a2.get('/api/reports/preview?' + pv).status_code == 200             # 같은 사용자라도 종류가 다르면 허용
    assert db.execute('SELECT count(*) AS n FROM report').fetchone()['n'] == n  # 429 는 실패 이력을 남기지 않는다
    override('report.max_concurrent', 5)
    assert post(a2, items=['SEVERITY_THREATS']).status_code == 429                                          # 사용자당 파일 생성 1건
    gate.set()
    t.join(100)
    assert res['first'].status_code == 200
    assert post(a, items=['SEVERITY_THREATS']).status_code == 200 and post(b, items=['SEVERITY_THREATS']).status_code == 200            # 자리가 반납됨
    monkeypatch.setattr(report, '_sections', lambda *x, **k: (_ for _ in ()).throw(RuntimeError('x')))
    assert post(b, items=['SEVERITY_THREATS']).status_code == 500
    monkeypatch.setattr(report, '_sections', real)
    assert post(b, items=['SEVERITY_THREATS']).status_code == 200                                           # 예외 뒤에도 반납
    assert a.get(f'/api/reports/{last_id(a)}/download').status_code == 200


def test_preview_limit_and_per_user_preview(db, app, mk_user, override, monkeypatch):
    a, ua = as_role(app, mk_user, 'ANALYST')
    a2 = second_session(app, ua)
    b, _ = as_role(app, mk_user, 'ANALYST')
    override('report.preview_max_concurrent', 1)
    gate, entered, real = blocking_first_call(monkeypatch)
    pv = '/api/reports/preview?period_type=DAILY&items=SEVERITY_THREATS'
    res = {}
    t = threading.Thread(target=lambda: res.update(first=a.get(pv)))
    t.start()
    assert entered.wait(10)
    assert b.get(pv + ',TOP_IPS').status_code == 429                            # 미리 보기 전체 상한
    assert a2.get(pv + ',TOP_IPS').status_code == 429                           # 사용자당 1건
    assert post(b, items=['SEVERITY_THREATS']).status_code == 200                                           # 파일 생성은 막히지 않는다
    gate.set()
    t.join(100)
    assert res['first'].status_code == 200 and b.get(pv).status_code == 200


def test_preview_cache(cur, db, app, mk_user, override):
    override('report.preview_cache_sec', 60)
    an, _ = as_role(app, mk_user, 'ANALYST')
    d, start, _ = day(3)
    t = mk_target(db, active=False)
    q = f'/api/reports/preview?period_type=DAILY&date={d}&items=EVENT_STATS'
    first = an.get(q).json
    new_events(db, t, start + HOUR, [('ssh_auth_failed', 'LOW')])
    assert an.get(q).json == first                                              # 캐시 (조건 같음)
    other = an.get(q + ',TOP_IPS').json
    assert other['sections']['EVENT_STATS']['total'] == first['sections']['EVENT_STATS']['total'] + 1   # 조건이 다르면 새로 계산
    report.clear_cache()
    assert an.get(q).json['sections']['EVENT_STATS']['total'] == first['sections']['EVENT_STATS']['total'] + 1


def test_live_hours_limit_503(db, app, mk_user, override):
    an, _ = as_role(app, mk_user, 'ANALYST')
    override('report.max_live_hours', 1)                                        # 집계가 없으면 하루(24시간)가 전부 실시간
    r = an.get('/api/reports/preview?period_type=DAILY&items=EVENT_STATS')
    assert r.status_code == 503 and '집계' in r.json['error']
    r = post(an)
    assert r.status_code == 503
    assert an.get('/api/reports?size=1').json['content'][0]['status'] == 'FAIL'
    override('report.max_live_hours', 100000)
    assert post(an).status_code == 200


# ───────── 항목 · 날짜 · 타입 혼동 ─────────

def test_items_param(app, mk_user, db):
    an, _ = as_role(app, mk_user, 'ANALYST')
    pv = lambda q: an.get('/api/reports/preview?period_type=DAILY&' + q)   # noqa: E731
    assert pv('items=').status_code == 400 and pv('').status_code == 400 and pv('items=,,').status_code == 400
    assert pv('items=NOPE').status_code == 400 and pv('items=EVENT_STATS,NOPE').status_code == 400
    assert pv('items=event_stats').status_code == 400
    r = pv('items=TOP_IPS,EVENT_STATS,EVENT_STATS,TOP_IPS')
    assert r.status_code == 200 and list(r.json['sections']) == ['EVENT_STATS', 'TOP_IPS'] and r.json['kind'] == 'COMBINED'
    assert pv('items=%20EVENT_STATS%20,%20TOP_IPS').status_code == 200
    huge = ','.join(f'X{i}' for i in range(5000))
    r = pv('items=' + huge)
    assert r.status_code == 400
    r = post(an, items=['EVENT_STATS', 'EVENT_STATS', 'TOP_IPS'])
    assert r.status_code == 200
    assert an.get('/api/reports?size=1').json['content'][0]['items'] == ['EVENT_STATS', 'TOP_IPS']     # 중복 제거 · 순서 고정
    for bad in ([], [''], ['EVENT_STATS', 3], [['EVENT_STATS']], [None], {'EVENT_STATS': 1}, 5, None, True, ['NOPE'] * 100000):
        assert post(an, items=bad).status_code in (400, 413), str(bad)[:40]
    assert post(an, items='EVENT_STATS,TOP_IPS').status_code == 200            # 문자열도 허용 (쉼표)
    big = post(an, items=[f'X{i}' for i in range(1000)])
    assert big.status_code == 400


@pytest.mark.parametrize('kw', [
    {'date': '20261125'}, {'date': '2026-11-25T00:00:00'}, {'date': '2026-02-30'}, {'date': '2026-1-5'}, {'date': 'x' * 100000},
    {'date': ['2026-11-25']}, {'date': {'a': 1}}, {'date': 20261125}, {'date': True}, {'date': '2999-01-01'},
    {'date': '2026-11-25 '}, {'date': '２０２６-１１-２５'}, {'date': '0000-00-00'},
])
def test_date_type_confusion_400(app, mk_user, kw):
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = post(an, **kw)
    assert r.status_code in (400, 413), (kw, r.status_code)


@pytest.mark.parametrize('kw', [
    {'period_type': ['DAILY']}, {'period_type': {'a': 1}},
    {'period_type': None}, {'period_type': 'daily'}, {'period_type': 1},
    {'format': ['CSV']}, {'format': {'a': 1}},
    {'format': None}, {'format': 'csv'}, {'format': 1},
])
def test_period_type_and_format_confusion_400(app, mk_user, kw):
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = post(an, **kw)
    assert r.status_code == 400, (kw, r.status_code)


def test_body_shapes_and_date_edges(app, mk_user, db):
    an, _ = as_role(app, mk_user, 'ANALYST')
    for body in ('null', '[]', '"x"', '1', '{', ''):
        assert an.post('/api/reports', data=body, content_type='application/json').status_code == 400, body
    assert an.post('/api/reports', data='x', content_type='text/plain').status_code in (400, 415)
    assert post(an, date=None).status_code == 200 and post(an, date='').status_code == 200   # 기본 = 어제
    for d in ('0001-01-01', '0001-01-07', '0001-12-31', '1970-01-01'):
        for pt in ('DAILY', 'WEEKLY', 'MONTHLY'):
            assert post(an, period_type=pt, date=d).status_code == 200, (pt, d)
    q = lambda s: an.get('/api/reports/preview?' + s)   # noqa: E731
    assert q('period_type=DAILY&items=EVENT_STATS&date=20261125').status_code == 400
    assert q('period_type=DAILY&items=EVENT_STATS&date=%5B%5D').status_code == 400
    assert q('items=EVENT_STATS').status_code == 400 and q('period_type=&items=EVENT_STATS').status_code == 400
    r = q('period_type=DAILY&items=EVENT_STATS&date=&date=2026-11-01')
    assert r.status_code in (200, 400)


def test_history_paging(app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    for q in ('page=abc', 'size=abc', 'page=1000000&size=200', 'page=1.5'):
        assert an.get('/api/reports?' + q).status_code == 400, q
    r = an.get('/api/reports?page=-1&size=9999')
    assert r.status_code == 200 and (r.json['page'], r.json['size']) == (0, 200)

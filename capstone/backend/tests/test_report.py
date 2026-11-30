"""영역 7 보고서: 기간 계산 · 항목 허용 목록 · 종류 · VIEWER 403 · 대시보드와 같은 숫자 · CSV(BOM · 수식 주입) ·
PDF(한글 글꼴) · 이력 · 감사 · 다시 생성 표시 · 동시 상한 429 · 시간 상한 503."""
from datetime import date, datetime, timedelta

import pytest

import run
from conftest import do_login, mk_target, setting
from database.db import connect
from detectsupport import override, uid  # noqa: F401
from logsupport import mk_event, mk_raw
from services import dashboard, report
from services.common import KST, ApiError, now_utc

_c = connect(run.app.config)
HAS_TABLE = _c.execute("SELECT to_regclass('report') IS NOT NULL AS b").fetchone()['b']
_c.close()
needs_table = pytest.mark.skipif(not HAS_TABLE, reason='database/12_report.sql 미적용 (init_db.sh 로 적용 필요)')

NOW = datetime(2026, 11, 30, 15, 0, tzinfo=KST)   # 월요일


def as_role(app, mk_user, role):
    u = mk_user(role)
    c = app.test_client()
    assert do_login(c, u).status_code == 200
    return c, u


@pytest.fixture(autouse=True)
def _no_dash_cache(override):
    dashboard.clear_cache()
    report.clear_cache()
    override('report.max_live_hours', 100000)   # siren_test 는 시간별 집계가 비어 있을 수 있다


# ───────── 기간 계산 ─────────

@pytest.mark.parametrize('ptype,d,start,end', [
    ('WEEKLY', '2026-12-31', date(2026, 12, 28), date(2027, 1, 3)),    # 연도 경계
    ('WEEKLY', '2026-03-01', date(2026, 2, 23), date(2026, 3, 1)),     # 월 경계 (일요일)
    ('WEEKLY', '2026-11-23', date(2026, 11, 23), date(2026, 11, 29)),  # 월요일
    ('MONTHLY', '2028-02-10', date(2028, 2, 1), date(2028, 2, 29)),    # 윤년
    ('MONTHLY', '2027-02-28', date(2027, 2, 1), date(2027, 2, 28)),
    ('MONTHLY', '2026-12-31', date(2026, 12, 1), date(2026, 12, 31)),  # 말일
    ('DAILY', '2026-02-28', date(2026, 2, 28), date(2026, 2, 28)),
])
def test_period_edges(ptype, d, start, end):
    s, e, a, b, _ = report.period(ptype, d, datetime(2028, 12, 31, 23, 0, tzinfo=KST))
    assert (s, e) == (start, end)
    assert a == datetime.combine(start, datetime.min.time(), KST)
    assert b == datetime.combine(end + timedelta(days=1), datetime.min.time(), KST)


def test_period_defaults_progress_and_future():
    assert report.period('DAILY', None, NOW)[:2] == (date(2026, 11, 29), date(2026, 11, 29))
    assert report.period('WEEKLY', None, NOW)[:2] == (date(2026, 11, 23), date(2026, 11, 29))
    assert report.period('MONTHLY', None, NOW)[:2] == (date(2026, 10, 1), date(2026, 10, 31))
    assert report.period('WEEKLY', None, NOW)[4] is False
    s, e, a, b, progress = report.period('MONTHLY', '2026-11-05', NOW)   # 이번 달 = 진행 중
    assert progress is True and b == NOW and e == date(2026, 11, 30)
    assert report.period('DAILY', '2026-11-30', NOW)[4] is True
    for bad in (('DAILY', '2026-12-01'), ('DAILY', '2026-13-01'), ('YEARLY', '2026-11-01')):
        with pytest.raises(ApiError) as ex:
            report.period(*bad, NOW)
        assert ex.value.status == 400


def test_items_allowlist_and_kind():
    assert report.items_of('TOP_IPS,EVENT_STATS') == ['EVENT_STATS', 'TOP_IPS']   # 보고서 순서로
    assert report.kind_of(['EVENT_STATS', 'TARGET_LOG_STATS']) == 'SECURITY_STATUS'
    assert report.kind_of(['SEVERITY_THREATS', 'ATTACK_TYPES', 'TOP_IPS']) == 'THREAT_ANALYSIS'
    assert report.kind_of(['EVENT_STATS', 'TOP_IPS']) == 'COMBINED'
    for bad in ('', 'NOPE', 'EVENT_STATS,NOPE', ['EVENT_STATS', 3], {'x': 1}):
        with pytest.raises(ApiError) as ex:
            report.items_of(bad)
        assert ex.value.status == 400


# ───────── 권한 ─────────

def test_viewer_forbidden_everywhere(app, mk_user):
    vw, _ = as_role(app, mk_user, 'VIEWER')
    assert vw.get('/api/reports/preview?period_type=DAILY&items=EVENT_STATS').status_code == 403
    assert vw.get('/api/reports').status_code == 403
    assert vw.post('/api/reports', json={'period_type': 'DAILY', 'items': ['EVENT_STATS'],
                                         'format': 'CSV'}).status_code == 403
    assert vw.get('/api/reports/1/download').status_code == 403
    assert app.test_client().get('/api/reports').status_code == 401


# ───────── 숫자 = 대시보드 함수 ─────────

def test_numbers_equal_dashboard_functions(db, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    t = mk_target(db, active=False)
    at = now_utc() - timedelta(minutes=1)
    mk_event(db, t, mk_raw(db, t, 'r ' + uid(), received_at=at), event_time=at, severity='HIGH')
    today = datetime.now(KST).date().isoformat()
    r = an.get(f'/api/reports/preview?period_type=DAILY&date={today}&items=' + ','.join(report.ITEMS))
    assert r.status_code == 200, r.json
    d = r.json
    assert d['kind'] == 'COMBINED' and d['in_progress'] is True and d['start_date'] == today
    sec = d['sections']
    c = connect(app.config)
    try:
        start = datetime.combine(date.fromisoformat(today), datetime.min.time(), KST)
        end = datetime.fromisoformat(d['generated_at'].replace('Z', '+00:00'))
        sp = dashboard.split(c, start, end)
        by_sev, by_bucket, by_type = dashboard.event_counts(c, start, dashboard.HOUR, sp)
        assert sec['EVENT_STATS']['by_severity'] == by_sev
        assert sec['EVENT_STATS']['total'] == sum(by_bucket.values()) == sum(p['count'] for p in sec['EVENT_STATS']['series'])
        assert all(p['t'].endswith('+09:00') for p in sec['EVENT_STATS']['series'])
        assert sec['ATTACK_TYPES'] == dashboard.attack_counts(c, by_type, 1000)
        assert sec['TOP_IPS'] == [dict(x) for x in dashboard.top_source_ips(c, start, end, 10)]
        assert sec['SEVERITY_THREATS'] == dashboard.threat_severity_counts(c, start, end)
        name = setting('parse.self_target_name')
        assert sec['TARGET_LOG_STATS'] == [dict(x) for x in dashboard.target_counts(c, sp, name, 1000)]
        mine = [x for x in dashboard.target_counts(c, sp, name) if x['target_id'] == t['target_id']]
        assert mine and mine[0]['count'] == 1
        assert all(x['name'] != name for x in sec['TARGET_LOG_STATS'])
    finally:
        c.close()
    w = an.get('/api/reports/preview?period_type=WEEKLY&items=EVENT_STATS').json['sections']['EVENT_STATS']
    assert len(w['series']) == 7 and all(len(p['t']) == 10 for p in w['series'])


# ───────── 파일 ─────────

def sample(**kw):
    return {'kind': 'COMBINED', 'title': '종합 보고서 (일간 2026-11-29)', 'period_type': 'DAILY',
            'start_date': '2026-11-29', 'end_date': '2026-11-29', 'in_progress': False,
            'generated_at': '2026-11-30T01:00:00.000Z',
            'sections': {'TARGET_LOG_STATS': [{'target_id': 1, 'name': '=HYPERLINK("x")', 'count': 3},
                                              {'target_id': 2, 'name': '웹서버', 'count': 1}],
                         'TOP_IPS': [{'source_ip': '198.18.0.1', 'count': 2}],
                         'SEVERITY_THREATS': {'CRITICAL': 1, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}}} | kw


def test_csv_bom_rows_and_formula_escape():
    out = report.to_csv(sample(), marker='다시 생성한 보고서 (원 생성 a, 재생성 b)')
    assert out.startswith(b'\xef\xbb\xbf')
    text = out.decode('utf-8-sig')
    assert '항목,구분,값' in text and '공격 IP 상위,198.18.0.1,2' in text and '수집 대상별 로그 수,웹서버,1' in text
    assert '"\'=HYPERLINK(""x"")"' in text                    # 수식 주입 방지
    assert '다시 생성한 보고서' in text and '종합 보고서' in text
    for v in ('+1', '-1', '@x', '\tx', '\rx'):
        assert report._cell(v) == "'" + v
    assert report._cell('정상') == '정상' and report._cell(5) == 5


def test_pdf_magic_and_korean_font(db):
    c = connect(run.app.config)
    try:
        out = report.to_pdf(c, sample())
    finally:
        c.close()
    assert out.startswith(b'%PDF')
    assert b'/FontFile' in out and b'NotoSansCJK' in out and b'/ToUnicode' in out   # 한글 글꼴이 들어갔다


def test_missing_font_clear_error(override):
    override('report.font_path', '/nonexistent/font.ttf')
    c = connect(run.app.config)
    try:
        with pytest.raises(ApiError) as ex:
            report.to_pdf(c, sample())
    finally:
        c.close()
    assert 'report.font_path' in ex.value.message


# ───────── 상한 ─────────

def test_concurrency_limit_429(override, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    override('report.preview_max_concurrent', 0)
    r = an.get('/api/reports/preview?period_type=DAILY&items=EVENT_STATS')
    assert r.status_code == 429 and '잠시 후' in r.json['error']


def test_time_limit_503(app, mk_user, monkeypatch):
    import psycopg

    def slow(*a, **k):
        raise psycopg.errors.QueryCanceled('canceling statement due to statement timeout')
    monkeypatch.setattr(report, '_sections', slow)
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = an.get('/api/reports/preview?period_type=DAILY&items=EVENT_STATS')
    assert r.status_code == 503 and '시간이 초과' in r.json['error']


# ───────── 생성 · 이력 · 감사 · 다시 생성 ─────────

def audits(db, rid):
    return [r['action'] for r in db.execute("SELECT action FROM admin_audit_log WHERE target_table = 'report' "
                                            "AND target_id = %s ORDER BY audit_id", (str(rid),)).fetchall()]


@needs_table
def test_generate_history_audit_and_regenerate(db, app, mk_user):
    an, u = as_role(app, mk_user, 'ANALYST')
    body = {'period_type': 'WEEKLY', 'date': '2026-11-25', 'items': ['TOP_IPS', 'EVENT_STATS'], 'format': 'CSV'}
    r = an.post('/api/reports', json=body)
    assert r.status_code == 200 and r.data.startswith(b'\xef\xbb\xbf')
    cd = r.headers['Content-Disposition']
    assert cd.startswith('attachment; filename="siren_report_combined_2026-11-23_2026-11-29.csv"') and "filename*=UTF-8''" in cd
    assert '다시 생성' not in r.data.decode('utf-8-sig')
    lst = an.get('/api/reports?size=5').json
    row = lst['content'][0]
    assert row['status'] == 'DONE' and row['kind'] == 'COMBINED' and row['created_by'] == u['login_id']
    assert row['items'] == ['EVENT_STATS', 'TOP_IPS'] and row['start_date'] == '2026-11-23' and row['file_format'] == 'CSV'
    rid = row['report_id']
    assert db.execute('SELECT file_path, file_size FROM report WHERE report_id = %s', (rid,)).fetchone() == \
        {'file_path': None, 'file_size': None}
    d = an.get(f'/api/reports/{rid}/download')
    assert d.status_code == 200 and '다시 생성한 보고서 (원 생성' in d.data.decode('utf-8-sig')
    assert audits(db, rid) == ['CREATE', 'DOWNLOAD']
    assert an.get('/api/reports/999999999/download').status_code == 404
    p = an.post('/api/reports', json=body | {'format': 'PDF'})
    assert p.status_code == 200 and p.data.startswith(b'%PDF') and p.mimetype == 'application/pdf'


@needs_table
def test_generate_failure_recorded(db, app, mk_user, monkeypatch, override):
    an, _ = as_role(app, mk_user, 'ANALYST')
    override('report.font_path', '/nonexistent/font.ttf')
    r = an.post('/api/reports', json={'period_type': 'DAILY', 'items': ['EVENT_STATS'], 'format': 'PDF'})
    assert r.status_code == 500 and 'report.font_path' in r.json['error']
    row = an.get('/api/reports?size=1').json['content'][0]
    assert row['status'] == 'FAIL'
    assert audits(db, row['report_id']) == ['CREATE']
    for bad in ({'period_type': 'DAILY', 'items': ['EVENT_STATS'], 'format': 'XLS'},
                {'period_type': 'DAILY', 'items': [], 'format': 'CSV'},
                {'period_type': 'DAILY', 'date': '2999-01-01', 'items': ['EVENT_STATS'], 'format': 'CSV'}):
        assert an.post('/api/reports', json=bad).status_code == 400

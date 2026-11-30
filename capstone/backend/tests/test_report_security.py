"""영역 7 보안점검: 보고서 전체 시간 예산 · 집계 지연 503 · 미리 보기/생성 상한 분리 · 사용자당 1건 · 미리 보기 캐시 ·
글꼴 경로 검증 · CSV 수식 주입(앞 공백 · 전각) · 다시 내려받기 실패 감사."""
import os
from datetime import timedelta

import pytest

import run
from config import Config
from database.db import connect
from detectsupport import override  # noqa: F401
from services import report
from services.common import ApiError
from test_report import as_role, audits, needs_table, sample

PREVIEW = '/api/reports/preview?period_type=DAILY&items=EVENT_STATS'


@pytest.fixture(autouse=True)
def _fresh(override):
    report.clear_cache()
    override('report.max_live_hours', 100000)   # siren_test 는 시간별 집계가 비어 있을 수 있다
    yield
    report.clear_cache()


# ───────── 1. 전체 시간 예산 · 집계 지연 ─────────

def test_budget_sets_remaining_and_expires(override, monkeypatch):
    override('report.timeout_ms', 1000)
    c = connect(run.app.config)
    try:
        now = [100.0]
        monkeypatch.setattr(report.clock, 'monotonic', lambda: now[0])
        b = report.Budget(c)
        now[0] += 0.4
        b()
        ms = c.execute("SELECT current_setting('statement_timeout') AS v").fetchone()['v']
        assert ms in ('599ms', '600ms')         # 남은 시간만큼 (부동소수 내림)
        now[0] += 0.7
        with pytest.raises(ApiError) as ex:
            b()
        assert ex.value.status == 503
    finally:
        c.rollback()
        c.close()


def test_too_many_live_hours_503(override, app, mk_user):
    override('report.max_live_hours', 0)        # 오늘(진행 중)은 현재 시각이 항상 원본
    an, _ = as_role(app, mk_user, 'ANALYST')
    from datetime import datetime
    from services.common import KST
    r = an.get(f'{PREVIEW}&date={datetime.now(KST).date().isoformat()}')
    assert r.status_code == 503 and '따라잡는' in r.json['error']


# ───────── 2. 상한 분리 · 사용자당 1건 · 캐시 ─────────

def test_preview_limit_separate_and_per_user(override, app, mk_user):
    a, ua = as_role(app, mk_user, 'ANALYST')
    b, _ = as_role(app, mk_user, 'ANALYST')
    override('report.max_concurrent', 0)        # 생성 상한은 미리 보기와 무관
    assert a.get(PREVIEW).status_code == 200
    report.clear_cache()
    report._per_user.add(('preview', ua['user_id']))   # a 의 미리 보기가 진행 중
    try:
        assert a.get(PREVIEW).status_code == 429
        assert b.get(PREVIEW).status_code == 200      # 다른 사용자는 된다
    finally:
        report._per_user.discard(('preview', ua['user_id']))
    report.clear_cache()
    override('report.preview_max_concurrent', 0)
    r = a.get(PREVIEW)
    assert r.status_code == 429 and '잠시 후' in r.json['error']


def test_preview_cache(override, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    first = an.get(PREVIEW).json
    assert an.get(PREVIEW).json['generated_at'] == first['generated_at']
    other = an.get(PREVIEW + ',TOP_IPS').json
    assert 'TOP_IPS' in other['sections']
    override('report.preview_cache_sec', 0)
    report.clear_cache()
    a1 = an.get(PREVIEW).json['generated_at']
    assert an.get(PREVIEW).json['generated_at'] >= a1


@needs_table
def test_create_per_user_limit(app, mk_user):
    an, u = as_role(app, mk_user, 'ANALYST')
    report._per_user.add(('file', u['user_id']))
    try:
        r = an.post('/api/reports', json={'period_type': 'DAILY', 'items': ['EVENT_STATS'], 'format': 'CSV'})
        assert r.status_code == 429
    finally:
        report._per_user.discard(('file', u['user_id']))


# ───────── 3. 글꼴 경로 ─────────

@pytest.mark.parametrize('case', ['outside', 'symlink_out', 'ext', 'size', 'missing'])
def test_font_path_hardening(case, tmp_path, override, monkeypatch):
    monkeypatch.setattr(Config, 'REPORT_FONT_DIRS', str(tmp_path))
    target = {'outside': '/etc/hostname', 'missing': str(tmp_path / 'none.ttf')}.get(case)
    if case == 'symlink_out':
        target = str(tmp_path / 'link.ttf')
        os.symlink('/etc/hostname', target)      # 허용 디렉터리 안의 링크라도 실제 경로가 밖이면 거절
    elif case == 'ext':
        target = str(tmp_path / 'font.txt')
        open(target, 'w').write('x')
    elif case == 'size':
        target = str(tmp_path / 'big.ttf')
        open(target, 'wb').write(b'0' * 100)
        override('report.font_max_bytes', 10)
    override('report.font_path', target)
    c = connect(run.app.config)
    try:
        with pytest.raises(ApiError) as ex:
            report.to_pdf(c, sample())
    finally:
        c.close()
    assert ex.value.status == 500 and ex.value.message == report.FONT_ERROR and target not in ex.value.message


def test_default_font_dir_allowed():
    c = connect(run.app.config)
    try:
        assert report.to_pdf(c, sample()).startswith(b'%PDF')
    finally:
        c.close()


# ───────── 4. CSV ─────────

@pytest.mark.parametrize('v', ['  =1+1', '\n=1', '＝SUM(A1)', '＋1', '－1', '＠x', ' \t@x'])
def test_csv_escape_extended(v):
    assert report._cell(v) == "'" + v


def test_csv_plain_untouched():
    for v in ('정상 값', '198.18.0.1', 'a=b'):
        assert report._cell(v) == v


# ───────── 5. 다시 내려받기 실패 감사 ─────────

@needs_table
def test_download_failure_audited(db, override, app, mk_user):
    an, _ = as_role(app, mk_user, 'ANALYST')
    r = an.post('/api/reports', json={'period_type': 'DAILY', 'items': ['EVENT_STATS'], 'format': 'PDF'})
    assert r.status_code == 200
    rid = an.get('/api/reports?size=1').json['content'][0]['report_id']
    override('report.font_path', '/etc/hostname')
    d = an.get(f'/api/reports/{rid}/download')
    assert d.status_code == 500 and d.json['error'] == report.FONT_ERROR
    assert audits(db, rid) == ['CREATE', 'DOWNLOAD']
    s = db.execute("SELECT summary FROM admin_audit_log WHERE target_table = 'report' AND target_id = %s "
                   "ORDER BY audit_id DESC LIMIT 1", (str(rid),)).fetchone()['summary']
    assert '실패' in s


def test_hours_before_oldest_data_not_live_counted(override, app, mk_user, monkeypatch):
    """Q5 a: 가장 오래된 원본보다 앞 시각은 원본이 없어 '집계 안 된 시간' 으로 세지 않는다 (503 아님)."""
    from services import dashboard
    from services.common import now_utc
    override('report.max_live_hours', 0)
    monkeypatch.setattr(dashboard, 'data_start', lambda conn: now_utc() + timedelta(days=1))
    an, _ = as_role(app, mk_user, 'ANALYST')
    assert an.get(PREVIEW).status_code == 200                       # 어제(DAILY 기본) = 원본 이전

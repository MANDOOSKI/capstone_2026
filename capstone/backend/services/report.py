"""7. 보고서 관리 (기능정의서 No 187–212).

보고서는 서버에 파일로 남기지 않는다: 요청 때 만들어 바로 내려 주고, report(TB_24)에는 조건만 기록한다
(file_path · file_size 는 쓰지 않아 NULL). 다시 내려받기는 저장된 조건으로 다시 만든다 (머리말에 '다시 생성한 보고서').
숫자는 대시보드와 같은 방식(services.dashboard 의 범위 집계: 시간별 집계 + 원본 실시간)으로 센다.
기간은 KST 달력 단위: 일간 = 그날, 주간 = 그날이 속한 월~일, 월간 = 그달 1일~말일.
"""
import calendar
import csv
import io
import logging
import os
import threading
import time as clock
from datetime import date, datetime, time, timedelta

from database.db import jsonb
from . import dashboard, settings
from .common import (KST, SEVERITIES, ApiError, ConcurrencyLimit, audit, config_value, current_user, iso, now_utc,
                     require_writable)

log = logging.getLogger(__name__)

MENU = "보고서 관리"
SECURITY, THREAT = "SECURITY", "THREAT"
# 포함 항목 허용 목록 (순서 = 보고서 안 순서) → (분류, 제목)
ITEMS = {
    "EVENT_STATS": (SECURITY, "이벤트 통계"),
    "TARGET_LOG_STATS": (SECURITY, "수집 대상별 로그 수"),
    "SEVERITY_THREATS": (THREAT, "위험 등급별 위협"),
    "ATTACK_TYPES": (THREAT, "공격 유형"),
    "TOP_IPS": (THREAT, "공격 IP 상위"),
}
KINDS = {"SECURITY_STATUS": "보안 현황 보고서", "THREAT_ANALYSIS": "위협 분석 보고서", "COMBINED": "종합 보고서"}
PERIOD_TYPES = {"DAILY": "일간", "WEEKLY": "주간", "MONTHLY": "월간"}
FORMATS = {"PDF": "application/pdf", "CSV": "text/csv; charset=utf-8"}
SEV_LABEL = {"CRITICAL": "심각", "HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음", "INFO": "정보"}
DEFAULTS = {"report.top_limit": 10, "report.max_concurrent": 2, "report.timeout_ms": 30000, "report.max_rows": 1000,
            "report.font_index": 1, "report.preview_max_concurrent": 2, "report.preview_cache_sec": 10,
            "report.max_live_hours": 48, "report.font_max_bytes": 50 * 1024 * 1024}
DEFAULT_FONT = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
FONT_EXTS = (".ttf", ".otf", ".ttc")
BUSY = "보고서 요청이 많습니다. 잠시 후 다시 시도하세요."

# 동시 실행 상한: 생성 · 다시 내려받기 와 미리 보기를 따로 (미리 보기가 생성을 막지 않게), 사용자당 각 1건
_files = ConcurrencyLimit(BUSY)
_previews = ConcurrencyLimit(BUSY)
_per_user, _per_user_lock = set(), threading.Lock()
# 미리 보기 결과 캐시 (조건별, report.preview_cache_sec 초). 보고서는 ANALYST 이상만 보고 가리는 값이 없어 역할 구분 없음
_cache, _cache_lock = {}, threading.Lock()


class _UserSlot:
    """사용자당 동시 1건 (kind = preview | file). 넘치면 429."""

    def __init__(self, conn, kind):
        self.key = (kind, current_user(conn)["user_id"])

    def __enter__(self):
        with _per_user_lock:
            if self.key in _per_user:
                raise ApiError(429, BUSY)
            _per_user.add(self.key)

    def __exit__(self, *exc):
        with _per_user_lock:
            _per_user.discard(self.key)


class Budget:
    """보고서 전체 쿼리 시간 예산 (report.timeout_ms). 쿼리마다 남은 시간을 statement_timeout 으로 건다."""

    def __init__(self, conn):
        self.conn = conn
        self.deadline = clock.monotonic() + _setting(conn, "report.timeout_ms") / 1000

    def __call__(self):
        left = int((self.deadline - clock.monotonic()) * 1000)
        if left <= 0:
            raise ApiError(503, "보고서 생성 시간이 초과되었습니다. 기간이나 항목을 줄여 다시 시도하세요.")
        self.conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(left),))


def _setting(conn, key):
    return settings.get_int(conn, key, DEFAULTS[key])


# ───────────── 조건 ─────────────

def period(period_type, date_s, now=None):
    """(시작일, 종료일, 시작 시각, 끝 시각, 진행 중). 끝 시각은 [시작, 끝) 의 끝 — 진행 중이면 지금."""
    if not isinstance(period_type, str) or period_type not in PERIOD_TYPES:
        raise ApiError.bad_request("기간 단위는 DAILY, WEEKLY, MONTHLY 중 하나입니다.")
    now = (now or now_utc()).astimezone(KST)
    today = now.date()
    if date_s is not None and not isinstance(date_s, str):
        raise ApiError.bad_request("날짜 형식은 YYYY-MM-DD 입니다.")
    if date_s:
        try:
            d = date.fromisoformat(date_s)
        except ValueError:
            raise ApiError.bad_request("날짜 형식은 YYYY-MM-DD 입니다.") from None
    else:   # 기본: 어제 · 지난주 · 지난달
        d = {"DAILY": today - timedelta(days=1), "WEEKLY": today - timedelta(days=7),
             "MONTHLY": today.replace(day=1) - timedelta(days=1)}[period_type]
    if d > today:
        raise ApiError.bad_request("미래 날짜의 보고서는 만들 수 없습니다.")
    if period_type == "DAILY":
        s = e = d
    elif period_type == "WEEKLY":
        s = d - timedelta(days=d.weekday())
        e = s + timedelta(days=6)
    else:
        s = d.replace(day=1)
        e = d.replace(day=calendar.monthrange(d.year, d.month)[1])
    start = datetime.combine(s, time.min, KST)
    full_end = datetime.combine(e + timedelta(days=1), time.min, KST)
    return s, e, start, min(full_end, now), full_end > now


def items_of(raw):
    """허용 목록 안의 항목만, 보고서 순서로. 쉼표 문자열(미리 보기) 또는 목록(생성)."""
    if isinstance(raw, str):
        raw = [x.strip() for x in raw.split(",") if x.strip()]
    if not isinstance(raw, list) or not raw or not all(isinstance(x, str) for x in raw):
        raise ApiError.bad_request("포함할 항목을 하나 이상 선택하세요.")
    unknown = sorted(set(raw) - set(ITEMS))
    if unknown:
        raise ApiError.bad_request(f"알 수 없는 항목입니다: {', '.join(unknown)}")
    return [k for k in ITEMS if k in raw]


def kind_of(items):
    groups = {ITEMS[k][0] for k in items}
    return "COMBINED" if len(groups) == 2 else ("SECURITY_STATUS" if SECURITY in groups else "THREAT_ANALYSIS")


def title_of(kind, period_type, s, e):
    span = s.isoformat() if s == e else f"{s.isoformat()} ~ {e.isoformat()}"
    return f"{KINDS[kind]} ({PERIOD_TYPES[period_type]} {span})"


# ───────────── 내용 ─────────────

def preview(conn, period_type, date_s, items):
    """미리 보기 (기록 없음): 캐시 → 사용자당 1건 · 미리 보기 상한(report.preview_max_concurrent) → build."""
    require_writable(conn)
    items = items_of(items)
    s = period(period_type, date_s)[0]
    key = (period_type, s, tuple(items))
    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None and hit[0] > clock.monotonic():
            return hit[1]
    with _UserSlot(conn, "preview"), _previews.slot(_setting(conn, "report.preview_max_concurrent")):
        data = build(conn, period_type, date_s, items)
    with _cache_lock:
        _cache[key] = (clock.monotonic() + _setting(conn, "report.preview_cache_sec"), data)
    return data


def clear_cache():
    with _cache_lock:
        _cache.clear()


def build(conn, period_type, date_s, items, now=None):
    """미리 보기 · 파일 공통 내용 (기록 · 동시 상한은 호출한 쪽). 전체 시간 예산 report.timeout_ms."""
    items = items_of(items)
    s, e, start, end, in_progress = period(period_type, date_s, now)
    kind = kind_of(items)
    sections = _sections(conn, items, period_type, start, end, Budget(conn))
    return {"kind": kind, "title": title_of(kind, period_type, s, e), "period_type": period_type,
            "start_date": s.isoformat(), "end_date": e.isoformat(), "in_progress": in_progress,
            "generated_at": iso(now_utc()), "items": items, "sections": sections}


def _sections(conn, items, period_type, start, end, budget):
    out = {}
    top = _setting(conn, "report.top_limit")
    budget()
    split = dashboard.split(conn, start, end)
    # 원본에서 셀 시간 수 (올림). 가장 오래된 원본보다 앞 시각은 원본이 없어 세지 않는다 (집계 상태도 만들지 않음)
    first = dashboard.data_start(conn)
    live = sum(-(-(b - max(a, first)) // dashboard.HOUR) for a, b in split[1] if first is not None and b > first)
    if live > _setting(conn, "report.max_live_hours"):
        raise ApiError(503, f"시간별 집계가 아직 따라잡는 중입니다 (집계 안 된 {live}시간). 잠시 후 다시 시도하거나 "
                            "관리자에게 다시 집계(dashboard-rebuild)를 요청하세요.")
    if "EVENT_STATS" in items or "ATTACK_TYPES" in items:
        budget()
        by_sev, by_bucket, by_type = dashboard.event_counts(conn, start, dashboard.HOUR, split)
    if "EVENT_STATS" in items:
        points = dashboard.hourly_points(start, end, dashboard.HOUR, by_bucket, inclusive=False)
        out["EVENT_STATS"] = {"total": sum(by_bucket.values()), "by_severity": by_sev,
                              "unit": "1h" if period_type == "DAILY" else "1d",
                              # 일간 = 시간별(ISO +09:00), 주간 · 월간 = 날짜별(YYYY-MM-DD)
                              "series": points if period_type == "DAILY"
                              else [{"t": p["t"][:10], "count": p["count"]} for p in dashboard.daily(points)]}
    if "TARGET_LOG_STATS" in items:
        from routes.collect_target import self_target_name   # 내부 대상(SIEM 자체 기록) 이름
        budget()
        out["TARGET_LOG_STATS"] = dashboard.target_counts(conn, split, self_target_name(conn),
                                                          _setting(conn, "report.max_rows"))
    if "SEVERITY_THREATS" in items:
        budget()
        out["SEVERITY_THREATS"] = dashboard.threat_severity_counts(conn, start, end)
    if "ATTACK_TYPES" in items:
        budget()
        out["ATTACK_TYPES"] = dashboard.attack_counts(conn, by_type, _setting(conn, "report.max_rows"))
    if "TOP_IPS" in items:
        budget()
        out["TOP_IPS"] = dashboard.top_source_ips(conn, start, end, top)
    return out


def rows(data):
    """[(항목, 구분, 값)] — CSV 행 · PDF 표 공통."""
    out = []
    for key, sec in data["sections"].items():
        label = ITEMS[key][1]
        if key == "EVENT_STATS":
            out.append((label, "전체", sec["total"]))
            out += [(label, f"등급 {SEV_LABEL[s]}({s})", sec["by_severity"][s]) for s in SEVERITIES]
            for p in sec["series"]:
                t = p["t"][11:16] if sec["unit"] == "1h" else p["t"][:10]
                out.append((label, f"추이 {t}", p["count"]))
        elif key == "TARGET_LOG_STATS":
            out += [(label, r["name"], r["count"]) for r in sec]
        elif key == "SEVERITY_THREATS":
            out += [(label, f"{SEV_LABEL[s]}({s})", sec[s]) for s in SEVERITIES]
        elif key == "ATTACK_TYPES":
            out += [(label, r["name"], r["count"]) for r in sec]
        elif key == "TOP_IPS":
            out += [(label, r["source_ip"], r["count"]) for r in sec]
    return out


def _header(data, marker):
    period = f"{data['start_date']} ~ {data['end_date']} (KST)" + (" · 진행 중 (생성 시각까지)" if data["in_progress"] else "")
    lines = [("보고서", data["title"]), ("기간", period), ("생성 시각", _kst_text(data["generated_at"]))]
    return lines + ([("비고", marker)] if marker else [])


def _kst_text(iso_s):
    return datetime.fromisoformat(iso_s.replace("Z", "+00:00")).astimezone(KST).strftime("%Y-%m-%d %H:%M:%S KST")


# ───────────── 파일 ─────────────

_FORMULA = ("=", "+", "-", "@", "\t", "\r", "\n", "\uff1d", "\uff0b", "\uff0d", "\uff20")   # 전각 ＝ ＋ － ＠ 포함


def _cell(v):
    """CSV 수식 주입 방지: 위 글자로 시작하는(앞 공백을 빼고 봐도) 문자열 칸 앞에 ' 를 붙인다."""
    if isinstance(v, str) and (v.startswith(_FORMULA) or v.lstrip().startswith(_FORMULA)):
        return "'" + v
    return v


def to_csv(data, marker=None):
    buf = io.StringIO()
    w = csv.writer(buf)
    for k, v in _header(data, marker):
        w.writerow([_cell(k), _cell(v)])
    w.writerow([])
    w.writerow(["항목", "구분", "값"])
    for r in rows(data):
        w.writerow([_cell(x) for x in r])
    return ("﻿" + buf.getvalue()).encode("utf-8")   # BOM: 엑셀이 UTF-8 로 연다


FONT_ERROR = "보고서 글꼴 설정을 확인하세요 (시스템 설정 report.font_path)."


def _font(conn):
    """글꼴 경로 검증: 실제 경로가 REPORT_FONT_DIRS(.env) 아래 · 확장자 .ttf/.otf/.ttc · report.font_max_bytes 이하.
    설정 화면(영역 8)에서 바꿀 수 있게 되므로 임의 파일을 읽지 않게 하고, 경로는 응답에 넣지 않는다(서버 로그에만)."""
    try:
        raw = str(settings.get(conn, "report.font_path"))
    except KeyError:
        raw = DEFAULT_FONT
    path = os.path.realpath(raw)
    dirs = [os.path.realpath(d) for d in str(config_value("REPORT_FONT_DIRS")).split(":") if d]
    problem = None
    if not any(path.startswith(d.rstrip(os.sep) + os.sep) for d in dirs):
        problem = "허용 디렉터리 밖"
    elif not path.lower().endswith(FONT_EXTS):
        problem = "확장자"
    elif not os.path.isfile(path):
        problem = "파일 없음"
    elif os.path.getsize(path) > _setting(conn, "report.font_max_bytes"):
        problem = "크기 초과"
    if problem:
        log.error("보고서 글꼴 사용 불가(%s): %s", problem, raw)
        raise ApiError(500, FONT_ERROR)
    return path, _setting(conn, "report.font_index")


def to_pdf(conn, data, marker=None):
    from fpdf import FPDF   # requirements.txt: fpdf2

    path, index = _font(conn)

    class Pdf(FPDF):
        def footer(self):
            self.set_y(-12)
            self.set_font("kr", size=8)
            self.cell(0, 8, f"{self.page_no()} / {{nb}}", align="C")

    pdf = Pdf(format="A4")
    pdf.set_title(data["title"])
    pdf.add_font("kr", fname=path, collection_font_number=index)   # TTC 면 번호 (Noto Sans CJK: 1 = KR)
    pdf.add_page()
    pdf.set_font("kr", size=16)
    pdf.cell(0, 10, data["title"], new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("kr", size=9)
    for k, v in _header(data, marker)[1:]:
        pdf.cell(0, 6, f"{k}: {v}", new_x="LMARGIN", new_y="NEXT")
    width = pdf.epw
    for key, label_rows in _grouped(rows(data)):
        pdf.ln(4)
        pdf.set_font("kr", size=12)
        pdf.cell(0, 8, key, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("kr", size=9)
        top = max([v for _, v in label_rows] + [1])
        for name, value in label_rows:
            if pdf.will_page_break(6):
                pdf.add_page()
            y = pdf.get_y()
            pdf.cell(width * 0.4, 6, str(name)[:60], border="B")
            pdf.cell(width * 0.15, 6, f"{value:,}", border="B", align="R")
            bar = width * 0.42 * value / top
            if bar:
                pdf.set_fill_color(90, 120, 200)
                pdf.rect(pdf.l_margin + width * 0.57, y + 1.5, bar, 3, style="F")
            pdf.ln(6)
    return bytes(pdf.output())


def _grouped(rs):
    groups = {}
    for item, name, value in rs:
        groups.setdefault(item, []).append((name, value))
    return groups.items()


def filename(data, fmt):
    return f"siren_report_{data['kind'].lower()}_{data['start_date']}_{data['end_date']}.{fmt.lower()}"


def render(conn, data, fmt, marker=None):
    return to_pdf(conn, data, marker) if fmt == "PDF" else to_csv(data, marker)


# ───────────── 생성 · 이력 · 다시 내려받기 ─────────────

def generate(conn, body):
    """조건 검증 → 파일 생성 → 이력(DONE) · 감사. 생성 중 오류면 이력(FAIL) · 감사를 따로 커밋하고 오류를 다시 낸다."""
    require_writable(conn)
    if not isinstance(body, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    fmt = body.get("format")
    if not isinstance(fmt, str) or fmt not in FORMATS:
        raise ApiError.bad_request("파일 형식은 PDF 또는 CSV 입니다.")
    items = items_of(body.get("items"))
    period_type = body.get("period_type")
    s, e, *_ = period(period_type, body.get("date"))
    cond = {"period_type": period_type, "start_date": s, "end_date": e, "items": items, "file_format": fmt,
            "kind": kind_of(items), "title": title_of(kind_of(items), period_type, s, e)}
    try:
        with _UserSlot(conn, "file"), _files.slot(_setting(conn, "report.max_concurrent")):
            data = build(conn, period_type, s.isoformat(), items)
            content = render(conn, data, fmt)
    except ApiError as err:
        if err.status == 429:   # 상한 초과는 생성 시도가 아니다
            raise
        _record_fail(conn, cond, err.message)
        raise
    except Exception as err:
        _record_fail(conn, cond, type(err).__name__)
        raise
    rid = _insert(conn, cond, "DONE")
    audit(conn, MENU, "CREATE", "report", rid, None, _audit_value(cond),
          f"보고서 생성: {cond['title']} ({fmt})")
    return filename(data, fmt), FORMATS[fmt], content


def _insert(conn, cond, status):
    return conn.execute(
        """
        INSERT INTO report (report_kind, title, period_type, start_date, end_date, items, file_format, status, created_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING report_id
        """, (cond["kind"], cond["title"], cond["period_type"], cond["start_date"], cond["end_date"],
              jsonb(cond["items"]), cond["file_format"], status, current_user(conn)["user_id"])).fetchone()["report_id"]


def _audit_value(cond):
    return {k: (v.isoformat() if isinstance(v, date) else v) for k, v in cond.items()}


def _record_fail(conn, cond, reason):
    conn.rollback()   # 실패한 트랜잭션(시간 초과 등)을 정리한 뒤 실패 이력만 남긴다
    rid = _insert(conn, cond, "FAIL")
    audit(conn, MENU, "CREATE", "report", rid, None, _audit_value(cond) | {"error": reason},
          f"보고서 생성 실패: {cond['title']} ({cond['file_format']})")
    conn.commit()


def history(conn, page, size):
    require_writable(conn)
    total = conn.execute("SELECT count(*) AS n FROM report").fetchone()["n"]
    rs = conn.execute(
        """
        SELECT r.*, u.login_id FROM report r LEFT JOIN admin_user u ON u.user_id = r.created_by
         ORDER BY r.created_at DESC, r.report_id DESC LIMIT %s OFFSET %s
        """, (size, page * size)).fetchall()
    return {"content": [{
        "report_id": r["report_id"], "title": r["title"], "kind": r["report_kind"], "period_type": r["period_type"],
        "start_date": r["start_date"].isoformat(), "end_date": r["end_date"].isoformat(), "items": r["items"],
        "file_format": r["file_format"], "status": r["status"], "created_by": r["login_id"],
        "created_at": iso(r["created_at"]),
    } for r in rs], "total": total, "page": page, "size": size}


def download(conn, report_id):
    """저장된 조건으로 다시 만든다. 머리말에 원 생성 · 재생성 시각."""
    require_writable(conn)
    r = conn.execute("SELECT * FROM report WHERE report_id = %s", (report_id,)).fetchone()
    if r is None:
        raise ApiError.not_found("보고서")
    marker = (f"다시 생성한 보고서 (원 생성 {r['created_at'].astimezone(KST):%Y-%m-%d %H:%M:%S}, "
              f"재생성 {now_utc().astimezone(KST):%Y-%m-%d %H:%M:%S})")
    try:
        with _UserSlot(conn, "file"), _files.slot(_setting(conn, "report.max_concurrent")):
            data = build(conn, r["period_type"], r["start_date"].isoformat(), r["items"])
            content = render(conn, data, r["file_format"], marker)
    except Exception as err:
        if not (isinstance(err, ApiError) and err.status == 429):   # 상한 초과는 시도가 아니다
            conn.rollback()
            reason = err.message if isinstance(err, ApiError) else type(err).__name__
            audit(conn, MENU, "DOWNLOAD", "report", report_id, None, {"file_format": r["file_format"], "error": reason},
                  f"보고서 다시 내려받기 실패: {r['title']} ({r['file_format']})")
            conn.commit()
        raise
    audit(conn, MENU, "DOWNLOAD", "report", report_id, None, {"file_format": r["file_format"]},
          f"보고서 다시 내려받기: {r['title']} ({r['file_format']})")
    return filename(data, r["file_format"]), FORMATS[r["file_format"]], content

"""8. 시스템 설정 (기능정의서 No 213–238): 설정값 · 경보 정책 · 화면 설정 · 시스템 상태 · 저장 공간 · 이력.

설정값은 system_setting 의 메타데이터(13_settings.sql: value_type · min/max · enum · editable)로 검증한다.
값은 각 프로세스가 SETTINGS_CACHE_SEC(60초) 캐시로 읽으므로 바꾼 뒤 최대 그 시간 안에 반영된다 (applied_within_sec).
"""
import json
import os
import re
import shutil
from datetime import timedelta

from database.db import jsonb
from . import settings
from .common import (KST, SEVERITIES, ApiError, audit, config_value, current_user, iso, now_utc, require_admin,
                     truncate)

MENU = "시스템 설정"
_TIME = re.compile(r"([01]\d|2[0-3]):[0-5]\d")
_SECRET = re.compile(r"pass|pwd|secret|token|credential|hash|api[_-]?key|authorization|cookie|session|private", re.I)
DEFAULTS = {"system.heartbeat_stale_sec": 30, "system.storage_top_limit": 10, "system.audit_value_max_chars": 2000,
            "alert.threshold_count_max": 10000, "alert.threshold_window_max_sec": 86400}
ALERT_MODES = ("IMMEDIATE", "THRESHOLD", "NONE")
THEMES = ("light", "dark", "system")
# 로그 조회 화면 정규화 이벤트 목록의 선택 칼럼 (발생 시각은 항상 표시). 기본은 모두 표시
LIST_COLUMN_KEYS = ("target_name", "event_type", "source_ip", "user_account", "severity")


def _setting(conn, key):
    return settings.get_int(conn, key, DEFAULTS[key])


def applied_within():
    return int(config_value("SETTINGS_CACHE_SEC"))


# ───────────── 설정값 (고급 표 · 전용 화면 공용) ─────────────

def _item(r):
    return {
        "key": r["setting_key"], "value": r["setting_value"], "description": r["description"],
        "value_type": r["value_type"], "min_value": _num(r["min_value"]), "max_value": _num(r["max_value"]),
        "enum_values": r["enum_values"], "editable": r["editable"], "category": r["category"],
        "updated_by": r["login_id"], "updated_at": iso(r["updated_at"]),
        "pending": None if r["p_value"] is None else {
            "new_value": r["p_value"], "requested_by": r["p_requested_by"],
            "requested_at": iso(r["p_requested_at"]), "effective_at": iso(r["p_effective_at"])},
    }


def _num(v):
    return None if v is None else int(v) if v == int(v) else float(v)


_SELECT = """
    SELECT s.*, u.login_id, p.new_value AS p_value, p.requested_at AS p_requested_at, p.effective_at AS p_effective_at,
           pu.login_id AS p_requested_by
      FROM system_setting s
      LEFT JOIN admin_user u ON u.user_id = s.updated_by
      LEFT JOIN setting_pending_change p ON p.setting_key = s.setting_key
      LEFT JOIN admin_user pu ON pu.user_id = p.requested_by
"""


def list_settings(conn):
    require_admin(conn)
    rows = conn.execute(f"{_SELECT} ORDER BY s.category NULLS LAST, s.setting_key").fetchall()
    return {"content": [_item(r) for r in rows], "applied_within_sec": applied_within()}


def validate(row, value):
    """메타데이터로 값 검증. 바꿀 수 없거나 형식 · 범위가 틀리면 ApiError(400)."""
    key, vt = row["setting_key"], row["value_type"]
    if not row["editable"] or vt is None or vt == "json":
        raise ApiError.bad_request(f"변경할 수 없는 설정입니다: {key}")
    lo, hi = row["min_value"], row["max_value"]
    if vt == "int":
        if not isinstance(value, int) or isinstance(value, bool):
            raise ApiError.bad_request(f"{key} 값은 정수여야 합니다.")
        if (lo is not None and value < lo) or (hi is not None and value > hi):
            raise ApiError.bad_request(f"{key} 값은 {_num(lo)} ~ {_num(hi)} 사이여야 합니다.")
    elif vt == "bool":
        if not isinstance(value, bool):
            raise ApiError.bad_request(f"{key} 값은 true/false 입니다.")
    elif vt == "string":
        if not isinstance(value, str):
            raise ApiError.bad_request(f"{key} 값은 문자열이어야 합니다.")
        if (lo is not None and len(value) < lo) or (hi is not None and len(value) > hi):
            raise ApiError.bad_request(f"{key} 값의 길이는 {_num(lo)} ~ {_num(hi)}자입니다.")
    elif vt == "enum":
        if value not in (row["enum_values"] or []):
            raise ApiError.bad_request(f"{key} 값은 {', '.join(map(str, row['enum_values'] or []))} 중 하나입니다.")
    elif vt == "time":
        if not isinstance(value, str) or not _TIME.fullmatch(value):
            raise ApiError.bad_request(f"{key} 값은 HH:MM (00:00 ~ 23:59) 형식입니다.")
    return value


# 함께 맞아야 하는 설정: 작은 쪽 <= 큰 쪽 × 배수 (strict 면 <)
# dashboard.stat_timeout_ms 와 report.timeout_ms 는 관계가 없다: 보고서는 집계를 만들지 않고 읽기만 한다
_PAIRS = [
    ("auth.password_min_length", "auth.password_max_length", 1, False),
    ("auth.session_idle_min", "auth.session_absolute_hours", 60, False),          # 분 <= 시간 × 60
    ("ui.session_refresh_sec", "auth.session_idle_min", 60, True),                # 세션 확인 주기 < 미사용 만료
    ("report.preview_max_concurrent", "report.max_concurrent", 1, False),
    ("dashboard.refresh_min_sec", "dashboard.refresh_sec", 1, False),
    ("collect.heartbeat_sec", "collect.heartbeat_stale_sec", 1, False),           # 주기보다 짧은 지연 기준은 늘 비정상
    ("parse.heartbeat_sec", "parse.heartbeat_stale_sec", 1, False),
    ("detect.default_window_sec", "detect.time_window_max_sec", 1, False),
]
# 줄이면 바로 적용하지 않고 log.retention_reduce_delay_days 뒤에 적용하는 설정 (Q6 a). 늘리면 바로
DELAYED_DECREASE = ("log.retention_days", "log.retention_reduce_delay_days")


def update_setting(conn, key, value):
    """설정 하나 변경 (ADMIN). 변경 전/후를 관리자 작업 이력에 남긴다."""
    require_admin(conn)
    row = conn.execute(f"{_SELECT} WHERE s.setting_key = %s FOR UPDATE OF s", (key,)).fetchone()
    if row is None:
        raise ApiError.not_found("설정")
    value = validate(row, value)
    for small, big, factor, strict in _PAIRS:
        if key in (small, big):
            other = conn.execute("SELECT setting_value AS v FROM system_setting WHERE setting_key = %s",
                                 (big if key == small else small,)).fetchone()
            lo, hi = (value, other and other["v"]) if key == small else (other and other["v"], value)
            if isinstance(lo, int) and isinstance(hi, int) and (lo >= hi * factor if strict else lo > hi * factor):
                unit = "" if factor == 1 else f" × {factor}"
                raise ApiError.bad_request(f"{small} 은(는) {big}{unit} 보다 {'작아야' if strict else '클 수 없'}습니다.")
    before = row["setting_value"]
    pending = conn.execute("SELECT * FROM setting_pending_change WHERE setting_key = %s FOR UPDATE", (key,)).fetchone()
    if key in DELAYED_DECREASE and isinstance(before, int) and value < before:
        return _schedule_decrease(conn, key, before, value, pending), 202
    if pending is not None:   # 늘리거나 같은 값 → 기다리던 단축 예약은 취소
        conn.execute("DELETE FROM setting_pending_change WHERE setting_key = %s", (key,))
        audit(conn, MENU, "CANCEL", "system_setting", key, {"pending": pending["new_value"]}, {"value": value},
              f"설정 {key} 단축 예약 취소 (값을 {value} 로 변경)")
    if before == value:
        row = conn.execute(f"{_SELECT} WHERE s.setting_key = %s", (key,)).fetchone()
        return {"setting": _item(row), "applied_within_sec": applied_within()}, 200
    conn.execute("UPDATE system_setting SET setting_value = %s, updated_by = %s, updated_at = now() WHERE setting_key = %s",
                 (jsonb(value), current_user(conn)["user_id"], key))
    audit(conn, MENU, "UPDATE", "system_setting", key, {"value": before}, {"value": value},
          f"설정 {key}: {before} → {value}")
    settings.clear_cache()   # 이 프로세스는 바로, 다른 프로세스는 캐시 시간 안에
    row = conn.execute(f"{_SELECT} WHERE s.setting_key = %s", (key,)).fetchone()
    return {"setting": _item(row), "applied_within_sec": applied_within()}, 200


def _schedule_decrease(conn, key, before, value, pending):
    """보관 기간(또는 그 유예 기간) 단축 예약. 기존 예약은 바꾼다. 감사 action RETENTION_REDUCE 는 파서(selfwatch)가
    siren_retention_reduce 이벤트로 만들고, 시드 탐지 규칙이 위협 · 경보로 올린다."""
    days = settings.get_int(conn, "log.retention_reduce_delay_days", 7)
    effective = now_utc() + timedelta(days=days)
    uid = current_user(conn)["user_id"]
    conn.execute(
        """
        INSERT INTO setting_pending_change (setting_key, new_value, requested_by, requested_at, effective_at)
        VALUES (%s, %s, %s, now(), %s)
        ON CONFLICT (setting_key) DO UPDATE
           SET new_value = EXCLUDED.new_value, requested_by = EXCLUDED.requested_by,
               requested_at = EXCLUDED.requested_at, effective_at = EXCLUDED.effective_at
        """, (key, jsonb(value), uid, effective))
    at = f"{effective.astimezone(KST):%Y-%m-%d %H:%M}"
    audit(conn, MENU, "RETENTION_REDUCE", "system_setting", key,
          {"value": before, "pending": None if pending is None else pending["new_value"]},
          {"pending": value, "effective_at": iso(effective)},
          f"설정 {key} 단축 예약: {before} → {value} ({at} 적용)" + ("" if pending is None else " — 기존 예약 교체"))
    row = conn.execute(f"{_SELECT} WHERE s.setting_key = %s", (key,)).fetchone()
    label = "보관 기간 단축" if key == "log.retention_days" else "설정 단축"
    return {"setting": _item(row), "pending": _item(row)["pending"], "applied_within_sec": applied_within(),
            "message": f"{label}은 {days}일 뒤({at}) 적용됩니다. 그 전에 취소할 수 있습니다."}


def cancel_pending(conn, key):
    """단축 예약 취소 (ADMIN 누구나)."""
    require_admin(conn)
    p = conn.execute("DELETE FROM setting_pending_change WHERE setting_key = %s RETURNING *", (key,)).fetchone()
    if p is None:
        raise ApiError.not_found("예약된 변경")
    audit(conn, MENU, "CANCEL", "system_setting", key, {"pending": p["new_value"], "effective_at": iso(p["effective_at"])},
          None, f"설정 {key} 단축 예약 취소")
    row = conn.execute(f"{_SELECT} WHERE s.setting_key = %s", (key,)).fetchone()
    return {"setting": _item(row), "applied_within_sec": applied_within()}


def apply_due_changes(conn):
    """예약 시각이 지난 단축을 적용 (호출한 쪽 트랜잭션). 감사 작업자 = 예약한 관리자. 반환: 적용 건수.
    보관 기간 정리(services.retention)가 정리 전에 부른다."""
    rows = conn.execute("SELECT p.*, s.setting_value AS before FROM setting_pending_change p "
                        "JOIN system_setting s ON s.setting_key = p.setting_key "
                        "WHERE p.effective_at <= now() FOR UPDATE OF p SKIP LOCKED").fetchall()
    for p in rows:
        conn.execute("UPDATE system_setting SET setting_value = %s, updated_by = %s, updated_at = now() "
                     "WHERE setting_key = %s", (jsonb(p["new_value"]), p["requested_by"], p["setting_key"]))
        conn.execute("DELETE FROM setting_pending_change WHERE setting_key = %s", (p["setting_key"],))
        audit(conn, MENU, "UPDATE", "system_setting", p["setting_key"], {"value": p["before"]}, {"value": p["new_value"]},
              f"보관 기간 단축 적용 (예약 {p['requested_at'].astimezone(KST):%Y-%m-%d %H:%M}): "
              f"{p['setting_key']} {p['before']} → {p['new_value']}", selflog=False, actor_id=p["requested_by"])
    if rows:
        settings.clear_cache()
    return len(rows)


# ───────────── 경보 정책 (No 225–228) ─────────────

def _policy_rows(conn):
    rows = conn.execute(
        """
        SELECT p.*, u.login_id FROM alert_policy p LEFT JOIN admin_user u ON u.user_id = p.updated_by
        """).fetchall()
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return [{"severity": r["severity"], "alert_mode": r["alert_mode"], "threshold_count": r["threshold_count"],
             "threshold_window_sec": r["threshold_window_sec"], "updated_by": r["login_id"],
             "updated_at": iso(r["updated_at"])} for r in sorted(rows, key=lambda r: order[r["severity"]])]


def alert_policy(conn):
    return {"content": _policy_rows(conn), "modes": list(ALERT_MODES),
            "threshold_count_max": _setting(conn, "alert.threshold_count_max"),
            "threshold_window_max_sec": _setting(conn, "alert.threshold_window_max_sec")}


def update_alert_policy(conn, body):
    """정책 변경 (ADMIN). 본문 {"content": [{severity, alert_mode, threshold_count?, threshold_window_sec?}]} — 준 등급만.
    THRESHOLD 는 건수 · 시간 창 둘 다 필요, 그 밖은 둘 다 비운다. 새로 만드는 경보에만 적용된다."""
    require_admin(conn)
    items = body.get("content") if isinstance(body, dict) else None
    if not isinstance(items, list) or not items:
        raise ApiError.bad_request("변경할 정책을 입력하세요.")
    cmax, wmax = _setting(conn, "alert.threshold_count_max"), _setting(conn, "alert.threshold_window_max_sec")
    seen = set()
    for p in items:
        if not isinstance(p, dict) or p.get("severity") not in SEVERITIES or p["severity"] in seen:
            raise ApiError.bad_request("위험 등급을 확인하세요.")
        seen.add(p["severity"])
        mode = p.get("alert_mode")
        if mode not in ALERT_MODES:
            raise ApiError.bad_request("경보 방식은 IMMEDIATE, THRESHOLD, NONE 중 하나입니다.")
        count, window = p.get("threshold_count"), p.get("threshold_window_sec")
        if mode == "THRESHOLD":
            for v, lo, hi, label in ((count, 1, cmax, "건수"), (window, 60, wmax, "시간 창(초)")):
                if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                    raise ApiError.bad_request(f"THRESHOLD 의 {label}는 {lo} ~ {hi} 사이 정수입니다.")
        else:
            p["threshold_count"] = p["threshold_window_sec"] = None
    uid = current_user(conn)["user_id"]
    for p in items:
        before = conn.execute("SELECT alert_mode, threshold_count, threshold_window_sec FROM alert_policy "
                              "WHERE severity = %s FOR UPDATE", (p["severity"],)).fetchone()
        after = {"alert_mode": p["alert_mode"], "threshold_count": p["threshold_count"],
                 "threshold_window_sec": p["threshold_window_sec"]}
        if before == after:
            continue
        conn.execute("UPDATE alert_policy SET alert_mode = %s, threshold_count = %s, threshold_window_sec = %s, "
                     "updated_by = %s, updated_at = now() WHERE severity = %s",
                     (p["alert_mode"], p["threshold_count"], p["threshold_window_sec"], uid, p["severity"]))
        audit(conn, MENU, "UPDATE", "alert_policy", p["severity"], dict(before), after,
              f"경보 정책 {p['severity']}: {before['alert_mode']} → {p['alert_mode']}")
    return {"content": _policy_rows(conn)}


def thresholds(conn):
    """활성 탐지 규칙의 임계값 요약 (읽기 전용, 규칙 화면 링크용)."""
    rows = conn.execute(
        """
        SELECT rule_id, name, detect_method, threshold_count, time_window_sec, severity FROM detection_rule
         WHERE is_active AND deleted_at IS NULL ORDER BY rule_id
        """).fetchall()
    return {"content": rows}


# ───────────── 화면 설정 (TB_22, 사용자별) ─────────────

def _uid(conn):
    user = current_user(conn)
    if user is None:
        raise ApiError(401, "로그인이 필요합니다.")
    return user["user_id"]


def preferences(conn):
    row = conn.execute("SELECT theme, list_columns FROM user_preference WHERE user_id = %s", (_uid(conn),)).fetchone()
    cols = row["list_columns"] if row and isinstance(row["list_columns"], dict) else {}
    return {"theme": (row["theme"] if row else "SYSTEM").lower(),
            "list_columns": {k: cols.get(k, True) is not False for k in LIST_COLUMN_KEYS},
            "list_column_keys": list(LIST_COLUMN_KEYS)}


def save_preferences(conn, data):
    """부분 수정. 이 함수는 theme · list_columns 만, 대시보드 설정은 dashboard_* 만 고치므로(한 문장 UPSERT,
    list_columns 는 jsonb 병합) 두 화면이 서로의 값을 덮어쓰지 않는다. 가림은 서버가 따로 강제한다."""
    if not isinstance(data, dict) or not data or set(data) - {"theme", "list_columns"}:
        raise ApiError.bad_request("theme · list_columns 만 바꿀 수 있습니다.")
    theme = data.get("theme")
    if theme is not None and (not isinstance(theme, str) or theme not in THEMES):
        raise ApiError.bad_request("테마는 light, dark, system 중 하나입니다.")
    cols = data.get("list_columns", {})
    if not isinstance(cols, dict):
        raise ApiError.bad_request("list_columns 형식은 {키: true/false} 입니다.")
    unknown = sorted(set(cols) - set(LIST_COLUMN_KEYS))
    if unknown:
        raise ApiError.bad_request(f"알 수 없는 칼럼입니다: {', '.join(unknown)}")
    if any(not isinstance(v, bool) for v in cols.values()):
        raise ApiError.bad_request("칼럼 표시 값은 true/false 입니다.")
    t = theme.upper() if theme else None
    conn.execute(
        """
        INSERT INTO user_preference (user_id, theme, list_columns) VALUES (%s, coalesce(%s, 'SYSTEM'), %s)
        ON CONFLICT (user_id) DO UPDATE
           SET theme = coalesce(%s, user_preference.theme),
               list_columns = user_preference.list_columns || EXCLUDED.list_columns,
               updated_at = now()
        """, (_uid(conn), t, jsonb(cols), t))
    return preferences(conn)


# ───────────── 시스템 상태 · 버전 (No 229–233) ─────────────

_version = None


def version():
    """backend/VERSION (한 번 읽어 둔다)."""
    global _version
    if _version is None:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")
        try:
            with open(path, encoding="utf-8") as f:
                _version = f.read().strip() or "unknown"
        except OSError:
            _version = "unknown"
    return _version


def status(conn):
    """서비스 상태: heartbeat 가 system.heartbeat_stale_sec 보다 오래됐거나 UP 이 아니면 비정상. 웹 · DB 는 이 요청이 곧 확인.
    보안점검: message(수집 포트 · 오류 분류 등 내부 정보)는 ADMIN 에게만."""
    stale = _setting(conn, "system.heartbeat_stale_sec")
    user = current_user(conn)
    admin = user is not None and user["role"] == "ADMIN"
    now = now_utc()
    services = []
    for r in conn.execute("SELECT * FROM service_status ORDER BY service_code"):
        old = now - r["last_heartbeat_at"] > timedelta(seconds=stale)
        services.append({"service_code": r["service_code"], "name": r["name"], "status": r["status"],
                         "version": r["version"], "message": r["message"] if admin else None,
                         "last_heartbeat_at": iso(r["last_heartbeat_at"]), "stale": old,
                         "healthy": r["status"] == "UP" and not old})
    for code, name in (("WEB", "웹 서버"), ("DATABASE", "데이터베이스")):
        services.append({"service_code": code, "name": name, "status": "UP", "version": version() if code == "WEB" else None,
                         "message": None, "last_heartbeat_at": iso(now), "stale": False, "healthy": True})
    return {"version": version(), "generated_at": iso(now), "stale_sec": stale, "services": services}


def storage(conn):
    """DB 크기 · 큰 테이블(파티션은 부모로 합산) · 디스크 사용량. 디스크 값은 DB 가 웹과 같은 호스트일 때만 의미가 있다."""
    require_admin(conn)
    db_size = conn.execute("SELECT pg_database_size(current_database()) AS n").fetchone()["n"]
    tables = conn.execute(
        """
        SELECT coalesce(pg_partition_root(c.oid), c.oid)::regclass::text AS name,
               sum(pg_total_relation_size(c.oid))::bigint AS bytes
          FROM pg_class c
         WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
         GROUP BY 1 ORDER BY 2 DESC LIMIT %s
        """, (_setting(conn, "system.storage_top_limit"),)).fetchall()
    path = config_value("STORAGE_PATH") or "/"
    try:
        du = shutil.disk_usage(path)
        disk = {"path": path, "total": du.total, "used": du.used, "free": du.free}
    except OSError:
        disk = None
    return {"database_bytes": db_size, "tables": tables, "disk": disk,
            "note": "디스크 사용량은 DB 가 웹 서버와 같은 호스트일 때만 정확합니다."}


# ───────────── 관리자 작업 이력 · 로그인 이력 (No 234–238) ─────────────

def _mask(v):
    """비밀 같은 키의 값은 *** (dict · list 안쪽까지)."""
    if isinstance(v, dict):
        return {k: ("***" if _SECRET.search(str(k)) else _mask(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [_mask(x) for x in v]
    return v


def _safe_value(v, limit):
    """비밀 같은 키는 *** 로, 큰 값은 잘라서."""
    v = _mask(v)
    text = json.dumps(v, ensure_ascii=False, default=str)
    return v if len(text) <= limit else {"_truncated": True, "preview": text[:limit]}


def audit_log(conn, start, end, actor, menu, page, size):
    require_admin(conn)
    clauses, args = ["a.created_at >= %s", "a.created_at < %s"], [start, end]
    if actor:
        clauses.append("u.login_id = %s")
        args.append(actor)
    if menu:
        clauses.append("a.menu = %s")
        args.append(menu)
    where = " WHERE " + " AND ".join(clauses)
    base = " FROM admin_audit_log a LEFT JOIN admin_user u ON u.user_id = a.user_id"
    total = conn.execute(f"SELECT count(*) AS n{base}{where}", args).fetchone()["n"]
    rows = conn.execute(f"SELECT a.*, u.login_id{base}{where} ORDER BY a.created_at DESC, a.audit_id DESC "
                        "LIMIT %s OFFSET %s", [*args, size, page * size]).fetchall()
    limit = _setting(conn, "system.audit_value_max_chars")
    menus = [r["menu"] for r in conn.execute("SELECT DISTINCT menu FROM admin_audit_log ORDER BY 1")]
    return {"content": [{
        "audit_id": r["audit_id"], "created_at": iso(r["created_at"]), "actor": r["login_id"],   # None = 시스템 자동
        "menu": r["menu"], "action": r["action"],
        "target": None if r["target_table"] is None else
        (r["target_table"] if r["target_id"] is None else f"{r['target_table']}:{r['target_id']}"),
        "summary": r["summary"], "client_ip": None if r["client_ip"] is None else str(r["client_ip"]),
        "before": None if r["before_value"] is None else _safe_value(r["before_value"], limit),
        "after": None if r["after_value"] is None else _safe_value(r["after_value"], limit),
    } for r in rows], "total": total, "page": page, "size": size, "menus": menus}


LOGIN_RESULTS = ("SUCCESS", "FAIL", "LOCKED", "LOGOUT", "EXPIRED")


def _login_id(r):
    """보안점검: 없는 계정으로 실패한 행의 입력 아이디는 잘못 친 비밀번호일 수 있다 → 앞 2글자 + ***."""
    if r["result"] == "FAIL" and not r["known"]:
        return r["input_login_id"][:2] + "***"
    return r["input_login_id"]


def login_history(conn, start, end, login_id, result, page, size):
    require_admin(conn)
    if result and result not in LOGIN_RESULTS:
        raise ApiError.bad_request(f"결과는 {', '.join(LOGIN_RESULTS)} 중 하나입니다.")
    clauses, args = ["created_at >= %s", "created_at < %s"], [start, end]
    if login_id:
        clauses.append("input_login_id = %s")
        args.append(truncate(login_id, 50))
    if result:
        clauses.append("result = %s")
        args.append(result)
    where = " WHERE " + " AND ".join(clauses)
    total = conn.execute(f"SELECT count(*) AS n FROM login_history{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"""
        SELECT h.*, EXISTS (SELECT 1 FROM admin_user u WHERE u.login_id = h.input_login_id) AS known
          FROM login_history h{where.replace("created_at", "h.created_at")}
         ORDER BY h.created_at DESC, h.history_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    return {"content": [{"history_id": r["history_id"], "created_at": iso(r["created_at"]),
                         "login_id": _login_id(r), "login_id_masked": _login_id(r) != r["input_login_id"],
                         "result": r["result"], "fail_reason": r["fail_reason"],
                         "client_ip": None if r["client_ip"] is None else str(r["client_ip"])} for r in rows],
            "total": total, "page": page, "size": size}

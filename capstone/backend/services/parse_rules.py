"""파싱 규칙 관리 (LogsPage '변환 결과' 탭 · 파싱 규칙). 조회는 routes/logs.py, 등록 · 수정 · 활성 · 시험은 여기.

웹에서 만들거나 고친 규칙은 is_custom = TRUE 가 되어, 시드 SQL(08 · 15 · 16 …)을 다시 실행해도 덮어쓰지 않는다.
파서는 parse.rule_refresh_sec(30초)마다 규칙을 다시 읽으므로 재시작이 필요 없다.
"""
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from psycopg import errors

from database.db import jsonb
from parser import engine
from . import settings
from .common import AUDIT_CREATE, AUDIT_UPDATE, SEVERITIES, ApiError, audit, blank_to_none, config_value
from .rules import DANGEROUS_REGEX, _sre_parse, dangerous_regex

MENU = "파싱 규칙"
TABLE = "parse_rule"
COLUMNS = ("parse_rule_id, name, category, log_type_code, event_type_code, priority, is_active, is_custom, is_seed, "
           "program_pattern, match_pattern, extract_pattern, field_mapping, time_format, updated_at")
CATEGORY = re.compile(r"[A-Z][A-Z0-9_]{1,29}")
PRIORITY_MIN, PRIORITY_MAX = 1, 31999   # 32000 이상은 마지막 안전망(Syslog 기본) 자리
PATTERN_MAX = 2000
SELF_EVENT_PREFIX = engine.SELF_EVENT_PREFIX   # SIEM 자체 기록 유형. 원문 경로에서 만들어지면 안 된다 (engine.parse 도 막는다)


def _risky(pattern):
    """위험 정규식(중첩 반복) 또는 판별할 수 없는 정규식(regex 모듈 전용 문법 등). 판별 못 하면 거절한다."""
    try:
        _sre_parse.parse(pattern)
    except Exception:
        return True
    return dangerous_regex(pattern)
SAMPLE_MAX = 8192


def _find(conn, rule_id, lock=False):
    row = conn.execute(f"SELECT {COLUMNS} FROM parse_rule WHERE parse_rule_id = %s{' FOR UPDATE' if lock else ''}",
                       (rule_id,)).fetchone()
    if row is None:
        raise ApiError.not_found("파싱 규칙")
    return row


def _protected(row):
    """SIEM 자체 기록 규칙과 마지막 안전망은 웹에서 바꾸지 않는다 (자체 기록 위조 방지 · 모든 로그 수용)."""
    if row["category"] == engine.SELF_CATEGORY or row["priority"] > PRIORITY_MAX:
        raise ApiError.bad_request("SIEM 자체 기록 규칙과 'Syslog 기본' 규칙은 바꿀 수 없습니다.")


def _text(req, key, max_len, required=False, label=None):
    v = req.get(key)
    if v is not None and not isinstance(v, str):
        raise ApiError.bad_request(f"{label or key} 값을 확인하세요.")
    v = blank_to_none(v)
    if v is None and required:
        raise ApiError.bad_request(f"{label or key}은(는) 필수입니다.")
    if v is not None and len(v) > max_len:
        raise ApiError.bad_request(f"{label or key}은(는) {max_len}자 이하로 입력하세요.")
    return v


def validate(conn, req, rule_id=None, check_name=True):
    """요청 본문 → 저장할 값. 정규식은 파서와 같은 방법(engine.compile_rules)으로 컴파일해 본다."""
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    v = {
        "name": _text(req, "name", 100, True, "규칙 이름"),
        "category": _text(req, "category", 30, True, "분류"),
        "log_type_code": _text(req, "log_type_code", 20, True, "로그 유형"),
        "event_type_code": _text(req, "event_type_code", 50, True, "이벤트 유형"),
        # 비우면 NULL = Syslog 헤더가 없는 원문(파일 업로드) 전용
        "program_pattern": _text(req, "program_pattern", 200, False, "프로그램 패턴"),
        "match_pattern": _text(req, "match_pattern", PATTERN_MAX, True, "판별 패턴"),
        "extract_pattern": _text(req, "extract_pattern", PATTERN_MAX, True, "추출 패턴"),
        "time_format": _text(req, "time_format", 50, False, "시각 형식"),
    }
    if not CATEGORY.fullmatch(v["category"]) or v["category"] == engine.SELF_CATEGORY:
        raise ApiError.bad_request("분류는 영문 대문자 · 숫자 · _ 로 2~30자입니다 (예: NETWORK_FW). SIEM_AUDIT 는 쓸 수 없습니다.")
    priority = req.get("priority")
    if isinstance(priority, str) and priority.strip().lstrip("-").isdigit():
        priority = int(priority)
    if not isinstance(priority, int) or isinstance(priority, bool) or not PRIORITY_MIN <= priority <= PRIORITY_MAX:
        raise ApiError.bad_request(f"우선순위는 {PRIORITY_MIN}~{PRIORITY_MAX} 사이 정수입니다 (작을수록 먼저).")
    v["priority"] = priority
    if not conn.execute("SELECT 1 FROM log_type WHERE log_type_code = %s", (v["log_type_code"],)).fetchone():
        raise ApiError.bad_request(f"알 수 없는 로그 유형입니다: {v['log_type_code']}")
    if v["event_type_code"].startswith(SELF_EVENT_PREFIX):
        raise ApiError.bad_request("SIEM 자체 기록 유형(siren_*)은 쓸 수 없습니다.")
    if not conn.execute("SELECT 1 FROM event_type WHERE event_type_code = %s", (v["event_type_code"],)).fetchone():
        raise ApiError.bad_request(f"알 수 없는 이벤트 유형입니다: {v['event_type_code']}")

    mapping = req.get("field_mapping") or {}
    if not isinstance(mapping, dict) or not all(isinstance(k, str) and isinstance(x, str) for k, x in mapping.items()):
        raise ApiError.bad_request("필드 매핑 값을 확인하세요.")
    mapping = {k.strip(): x for k, x in mapping.items() if k.strip()}
    if any(k.startswith("_") for k in mapping):
        raise ApiError.bad_request("'_' 로 시작하는 매핑(내부용)은 쓸 수 없습니다.")
    v["field_mapping"] = mapping

    for key, label in (("program_pattern", "프로그램 패턴"), ("match_pattern", "판별 패턴"), ("extract_pattern", "추출 패턴")):
        if v[key] and _risky(v[key]):
            raise ApiError.bad_request(f"{label}: {DANGEROUS_REGEX}")
    compiled, bad = engine.compile_rules([{**v, "parse_rule_id": rule_id or 0}])
    if bad:
        raise ApiError.bad_request(f"규칙을 컴파일할 수 없습니다: {bad[0][1][:200]}")
    groups = set(compiled[0].extract.groupindex)
    unknown = [k for k in mapping if k not in groups]
    if unknown:
        raise ApiError.bad_request(f"추출 패턴에 없는 그룹을 매핑했습니다: {', '.join(unknown)} "
                                   f"(그룹: {', '.join(sorted(groups)) or '없음'})")
    dup = check_name and conn.execute("SELECT 1 FROM parse_rule WHERE name = %s AND parse_rule_id <> %s",
                                      (v["name"], rule_id or 0)).fetchone()
    if dup:
        raise ApiError(409, "같은 이름의 파싱 규칙이 있습니다.")
    return v


def _params(v):
    return {**v, "field_mapping": jsonb(v["field_mapping"])}


def create(conn, req):
    v = validate(conn, req)
    try:
        row = _insert(conn, v)
    except errors.UniqueViolation:   # 동시 등록: 앞의 SELECT 검사를 둘 다 통과한 경우
        raise ApiError(409, "같은 이름의 파싱 규칙이 있습니다.") from None
    audit(conn, MENU, AUDIT_CREATE, TABLE, row["parse_rule_id"], None, row, f"파싱 규칙 등록: {row['name']}")
    return row


def _insert(conn, v):
    return conn.execute(
        f"""
        INSERT INTO parse_rule (name, category, log_type_code, event_type_code, priority, program_pattern,
                                match_pattern, extract_pattern, field_mapping, time_format, is_active, is_custom, is_seed)
        VALUES (%(name)s, %(category)s, %(log_type_code)s, %(event_type_code)s, %(priority)s, %(program_pattern)s,
                %(match_pattern)s, %(extract_pattern)s, %(field_mapping)s, %(time_format)s, TRUE, TRUE, FALSE)
        RETURNING {COLUMNS}
        """, _params(v)).fetchone()


def update(conn, rule_id, req):
    before = _find(conn, rule_id, lock=True)
    _protected(before)
    v = validate(conn, req, rule_id)
    if before["is_seed"] and v["name"] != before["name"]:
        # 시드 SQL 은 이름으로 같은 규칙을 찾는다. 이름을 바꾸면 업그레이드 때 원래 규칙이 다시 생긴다
        raise ApiError.bad_request("기본(시드) 규칙은 이름을 바꿀 수 없습니다. 새 규칙으로 등록하고 이 규칙은 중지하세요.")
    row = conn.execute(
        f"""
        UPDATE parse_rule
           SET name = %(name)s, category = %(category)s, log_type_code = %(log_type_code)s,
               event_type_code = %(event_type_code)s, priority = %(priority)s, program_pattern = %(program_pattern)s,
               match_pattern = %(match_pattern)s, extract_pattern = %(extract_pattern)s,
               field_mapping = %(field_mapping)s, time_format = %(time_format)s, is_custom = TRUE, updated_at = now()
         WHERE parse_rule_id = %(rule_id)s
        RETURNING {COLUMNS}
        """, {**_params(v), "rule_id": rule_id}).fetchone()
    audit(conn, MENU, AUDIT_UPDATE, TABLE, rule_id, before, row, f"파싱 규칙 수정: {row['name']}")
    return row


def set_active(conn, rule_id, active):
    rule = _find(conn, rule_id, lock=True)
    _protected(rule)
    if rule["is_active"] == active:
        return rule
    row = conn.execute(f"UPDATE parse_rule SET is_active = %s, updated_at = now() WHERE parse_rule_id = %s "
                       f"RETURNING {COLUMNS}", (active, rule_id)).fetchone()
    audit(conn, MENU, AUDIT_UPDATE, TABLE, rule_id, {"is_active": not active}, {"is_active": active},
          f"파싱 규칙 {'사용' if active else '중지'}: {row['name']}")
    return row


def test(conn, req):
    """저장하지 않고 시험: 지금 사용 중인 규칙들 사이에 이 규칙을 우선순위대로 끼워 넣고 표본 한 줄을 파싱한다.
    다른 규칙이 먼저 가져가면 그 규칙 이름을 돌려준다 (우선순위 충돌 확인)."""
    sample = req.get("sample") if isinstance(req, dict) else None
    if not isinstance(sample, str) or not sample.strip():
        raise ApiError.bad_request("시험할 로그 한 줄을 입력하세요.")
    if len(sample) > SAMPLE_MAX:
        raise ApiError.bad_request(f"표본은 {SAMPLE_MAX}자 이하로 입력하세요.")
    rule_id = req.get("parse_rule_id")
    rule_id = rule_id if isinstance(rule_id, int) and not isinstance(rule_id, bool) else None
    v = validate(conn, req, rule_id, check_name=False)   # 시험은 저장하지 않으므로 이름 중복은 보지 않는다
    if rule_id is not None:
        _protected(_find(conn, rule_id))
    rows = [r for r in conn.execute(
        """SELECT parse_rule_id, name, category, program_pattern, match_pattern, extract_pattern, field_mapping,
                  event_type_code, time_format, priority FROM parse_rule
            WHERE is_active AND parse_rule_id <> %s""", (rule_id or 0,)).fetchall()]
    candidate = {**v, "parse_rule_id": rule_id or 0, "name": v["name"]}
    rows.append(candidate)
    # 저장하면 새 규칙은 가장 큰 id 를 받으므로 같은 우선순위의 기존 규칙 뒤에 선다 (파서: ORDER BY priority, id)
    rows.sort(key=lambda r: (r["priority"], r["parse_rule_id"] or float("inf")))
    rules, _errors = engine.compile_rules(rows)   # 저장된 규칙의 컴파일 오류는 파서처럼 건너뛴다
    event_types = {r["event_type_code"]: r["log_type_code"]
                   for r in conn.execute("SELECT event_type_code, log_type_code FROM event_type")}
    now = datetime.now(timezone.utc)
    try:
        r = engine.parse(sample.strip("\r\n"), now, rules, event_types,
                         ZoneInfo(settings.get(conn, "parse.default_timezone")),
                         int(settings.get(conn, "parse.clock_skew_warn_sec")),
                         match_max=config_value("PARSE_MATCH_MAX_BYTES"), trust_time=True,
                         regex_timeout=settings.get_int(conn, "parse.regex_timeout_ms", 100) / 1000)
    except engine.ParseFail as e:
        mine = e.rule is not None and e.rule.id == (rule_id or 0) and e.rule.name == v["name"]
        return {"ok": False, "this_rule": mine, "rule": e.rule.name if e.rule else None, "reason": e.reason}
    mine = r["rule"].id == (rule_id or 0) and r["rule"].name == v["name"]
    return {
        "ok": True, "this_rule": mine, "rule": r["rule"].name,
        "event": {k: r[k] for k in ("event_type_code", "log_type_code", *engine.STD_FIELDS)}
                 | {"event_time": r["event_time"].isoformat(), "extra": r["extra"]},
    }


# ───────────── 이벤트 유형 추가 (새 파싱 규칙이 붙일 이름) ─────────────
EVENT_CODE = re.compile(r"[a-z][a-z0-9_]{1,49}")


def create_event_type(conn, req):
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    code = _text(req, "event_type_code", 50, True, "이벤트 유형 코드")
    if not EVENT_CODE.fullmatch(code) or code.startswith(SELF_EVENT_PREFIX):
        raise ApiError.bad_request("이벤트 유형 코드는 영문 소문자 · 숫자 · _ 로 2~50자이고 siren_ 으로 시작할 수 없습니다 (예: wget_download).")
    v = {
        "event_type_code": code,
        "name": _text(req, "name", 100, True, "이름"),
        "log_type_code": _text(req, "log_type_code", 20, True, "로그 유형"),
        "attack_type": _text(req, "attack_type", 50, False, "공격 유형"),
        "mitre_technique": _text(req, "mitre_technique", 20, False, "ATT&CK 기법"),
        "default_severity": req.get("default_severity") or "INFO",
    }
    if v["default_severity"] not in SEVERITIES:
        raise ApiError.bad_request("기본 등급을 선택하세요.")
    if not conn.execute("SELECT 1 FROM log_type WHERE log_type_code = %s", (v["log_type_code"],)).fetchone():
        raise ApiError.bad_request(f"알 수 없는 로그 유형입니다: {v['log_type_code']}")
    row = conn.execute(
        """
        INSERT INTO event_type (event_type_code, name, log_type_code, attack_type, mitre_technique, default_severity)
        VALUES (%(event_type_code)s, %(name)s, %(log_type_code)s, %(attack_type)s, %(mitre_technique)s,
                %(default_severity)s)
        ON CONFLICT (event_type_code) DO NOTHING
        RETURNING event_type_code, name, log_type_code, attack_type, mitre_technique, default_severity
        """, v).fetchone()
    if row is None:
        raise ApiError(409, "같은 코드의 이벤트 유형이 있습니다.")
    audit(conn, MENU, AUDIT_CREATE, "event_type", code, None, row, f"이벤트 유형 추가: {code}")
    return row

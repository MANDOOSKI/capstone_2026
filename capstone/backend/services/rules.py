"""탐지 규칙 관리 (WBS 5.1 · No 118–129).

기능-테이블 매핑: C detection_rule · admin_audit_log / R · U detection_rule / D detection_rule(논리)

detection_rule JSONB 컬럼 형식 (명세서 예시)
    condition_expr: {"all":[{"field":"extra.USER","op":"eq","value":"root"}]}   (모두 만족 시 일치)
    exceptions    : {"source_ip":["192.0.2.0/28"],"user_account":["svc-scanner"]}

field: normalized_event 컬럼명(event_type_code, log_type_code, target_id, source_ip, dest_ip, dest_port,
       user_account, host_name, event_time) 또는 extra.<키>
op   : eq, ne, contains, regex, in(value = 배열), between / not_between(숫자 "a-b"),
       hour_between / hour_not_between(event_time 의 KST 시각, "9-18" = 09:00~17:59)
"""
import re

try:   # 영역5 보강: 위험한 정규식 판별(H1)에 정규식 구문 분석기 사용 (3.11+ 는 re._parser)
    import re._parser as _sre_parse
except ImportError:
    import sre_parse as _sre_parse

from database.db import jsonb
from . import settings
from .common import (
    AUDIT_CREATE, AUDIT_DELETE, AUDIT_UPDATE, SEVERITIES, ApiError, audit, blank_to_none,
    current_user_id, iso,
)

MENU = "위협 탐지 규칙"
TABLE = "detection_rule"

DETECT_METHODS = ("CONDITION", "THRESHOLD")  # 조건 기반 / 반복 행위
METHOD_LABELS = {"CONDITION": "조건 기반", "THRESHOLD": "반복 행위"}

# detection_rule.group_by (명세서: SOURCE_IP/USER_ACCOUNT/TARGET)
GROUP_LABELS = {"SOURCE_IP": "출발지 IP", "USER_ACCOUNT": "사용자 계정", "TARGET": "수집 대상"}

FIELDS = {"event_type_code", "log_type_code", "target_id", "source_ip", "dest_ip", "dest_port",
          "user_account", "host_name", "event_time", "message"}
# message = 로그 원문 한 줄(raw_log.raw_message). 파싱 규칙이 없어 헤더만 남은 로그도 내용으로 탐지할 수 있다.
# 원문 전체는 같다/다르다로 비교할 일이 없어 포함 · 정규식만 허용한다
MESSAGE_OPS = {"contains", "regex"}
OPS = {"eq", "ne", "contains", "regex", "in", "between", "not_between", "hour_between", "hour_not_between"}
HOUR_OPS = {"hour_between", "hour_not_between"}
RANGE = re.compile(r"\s*(-?\d+)\s*-\s*(-?\d+)\s*")
# 영역5 보강(H1): 위험한 정규식 거절 문구
DANGEROUS_REGEX = "탐지 시간이 폭증할 수 있는 정규식입니다(중첩 반복). 패턴을 단순하게 바꾸세요"


def is_valid_field(field):
    return field in FIELDS or (field.startswith("extra.") and len(field) > len("extra."))


def as_text(value):
    """JSON 값을 문자열로 (배열 · null 이면 None). true → "true" (Jackson asText 와 같게)."""
    if value is None or isinstance(value, (list, dict)):
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def read_conditions(expr):
    if not expr:
        return []
    return expr.get("all") or []


def clean_exceptions(exceptions):
    """비어 있는 항목을 빼고, 다 비면 None (NULL 저장)."""
    if not exceptions:
        return None
    cleaned = {k: v for k, v in exceptions.items() if v}
    return cleaned or None


# ───────────── 조건 요약 문자열 ─────────────

def window_text(sec):
    if sec is None:
        return "-"
    if sec % 3600 == 0:
        return f"{sec // 3600}시간"
    if sec % 60 == 0:
        return f"{sec // 60}분"
    return f"{sec}초"


def _value_text(value):
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(as_text(v) or "" for v in value)
    return as_text(value) or ""


def describe_condition(c):
    f, op, v = c["field"], c["op"], _value_text(c.get("value"))
    return {
        "eq": f"{f}={v}",
        "ne": f"{f}≠{v}",
        "in": f"{f} ∈ {{{v}}}",
        "contains": f'{f} contains "{v}"',
        "regex": f"{f} ~ /{v}/",
        "between": f"{f} ∈ [{v.replace('-', '–')}]",
        "not_between": f"{f} ∉ [{v.replace('-', '–')}]",
        "hour_between": f"시각 ∈ [{v.replace('-', '–')}시]",
        "hour_not_between": f"시각 ∉ [{v.replace('-', '–')}시]",
    }.get(op, f"{f} {op} {v}")


def describe(rule, conditions):
    """규칙 조건을 사람이 읽는 한 줄로. 예: "ssh_auth_failed > 10회 / 5분 · 출발지 IP" """
    parts = []
    if rule["event_type_code"]:
        parts.append(rule["event_type_code"])
    parts += [describe_condition(c) for c in conditions]
    base = " AND ".join(parts) if parts else "(모든 이벤트)"
    if rule["detect_method"] == "THRESHOLD":
        group = GROUP_LABELS.get(rule["group_by"], rule["group_by"])
        return f"{base} > {rule['threshold_count']}회 / {window_text(rule['time_window_sec'])} · {group}"
    return base


# ───────────── 조회 ─────────────

def to_response(r):
    conditions = read_conditions(r["condition_expr"])
    return {
        "rule_id": r["rule_id"],
        "name": r["name"],
        "description": r["description"],
        "detect_method": r["detect_method"],
        "log_type_code": r["log_type_code"],
        "event_type_code": r["event_type_code"],
        "conditions": conditions,
        "group_by": r["group_by"],
        "time_window_sec": r["time_window_sec"],
        "threshold_count": r["threshold_count"],
        "severity": r["severity"],
        "suppress_sec": r["suppress_sec"],
        "exceptions": r["exceptions"] or {},
        "mitre_technique": r["mitre_technique"],
        "is_active": r["is_active"],
        "version": r["version"],
        "condition_text": describe(r, conditions),  # 목록 · 탐지 근거 화면용 조건 요약
        "created_by": r["created_by"],
        "created_at": iso(r["created_at"]),
        "updated_by": r["updated_by"],
        "updated_at": iso(r["updated_at"]),
    }


def list_rules(conn):
    rows = conn.execute("SELECT * FROM detection_rule WHERE deleted_at IS NULL ORDER BY rule_id").fetchall()
    return [to_response(r) for r in rows]


def get_rule(conn, rule_id):
    return to_response(_find(conn, rule_id))


def active_rules(conn):
    """탐지 엔진: 활성 규칙만 적용 (No 129)."""
    return conn.execute(
        "SELECT * FROM detection_rule WHERE is_active AND deleted_at IS NULL ORDER BY rule_id").fetchall()


def _find(conn, rule_id, lock=False):
    row = conn.execute(
        "SELECT * FROM detection_rule WHERE rule_id = %s AND deleted_at IS NULL" + (" FOR UPDATE" if lock else ""),
        (rule_id,)).fetchone()
    if row is None:
        raise ApiError.not_found("탐지 규칙")
    return row


# ───────────── 등록 · 수정 · 활성화 · 삭제 ─────────────

def create_rule(conn, req):
    v = _validate(conn, req)
    row = conn.execute(
        """
        INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code,
                                    condition_expr, group_by, time_window_sec, threshold_count, severity,
                                    suppress_sec, exceptions, mitre_technique, is_active, version, created_by)
        VALUES (%(name)s, %(description)s, %(detect_method)s, %(log_type_code)s, %(event_type_code)s,
                %(condition_expr)s, %(group_by)s, %(time_window_sec)s, %(threshold_count)s, %(severity)s,
                %(suppress_sec)s, %(exceptions)s, %(mitre_technique)s, TRUE, 1, %(user)s)
        RETURNING *
        """,
        {**_params(v), "user": current_user_id(conn)},
    ).fetchone()
    after = to_response(row)
    audit(conn, MENU, AUDIT_CREATE, TABLE, row["rule_id"], None, after, f"탐지 규칙 등록: {row['name']}")
    return after


def update_rule(conn, rule_id, req):
    """조건 변경 → version +1, 변경 내역을 관리자 이력에 기록 (No 125)."""
    v = _validate(conn, req)
    before = to_response(_find(conn, rule_id, lock=True))
    row = conn.execute(
        """
        UPDATE detection_rule
           SET name = %(name)s, description = %(description)s, detect_method = %(detect_method)s,
               log_type_code = %(log_type_code)s, event_type_code = %(event_type_code)s,
               condition_expr = %(condition_expr)s, group_by = %(group_by)s,
               time_window_sec = %(time_window_sec)s, threshold_count = %(threshold_count)s,
               severity = %(severity)s, suppress_sec = %(suppress_sec)s, exceptions = %(exceptions)s,
               mitre_technique = %(mitre_technique)s, version = version + 1,
               updated_by = %(user)s, updated_at = now()
         WHERE rule_id = %(rule_id)s
        RETURNING *
        """,
        {**_params(v), "user": current_user_id(conn), "rule_id": rule_id},
    ).fetchone()
    after = to_response(row)
    audit(conn, MENU, AUDIT_UPDATE, TABLE, rule_id, before, after,
          f"탐지 규칙 수정: {row['name']} (v{before['version']} → v{after['version']})")
    return after


def set_active(conn, rule_id, active):
    """활성화 / 비활성화 (No 129)."""
    rule = _find(conn, rule_id, lock=True)
    if rule["is_active"] == active:
        return to_response(rule)
    row = conn.execute(
        "UPDATE detection_rule SET is_active = %s, updated_by = %s, updated_at = now() WHERE rule_id = %s RETURNING *",
        (active, current_user_id(conn), rule_id),
    ).fetchone()
    audit(conn, MENU, AUDIT_UPDATE, TABLE, rule_id, {"is_active": not active}, {"is_active": active},
          f"탐지 규칙 {'활성화' if active else '비활성화'}: {row['name']}")
    return to_response(row)


def delete_rule(conn, rule_id):
    """논리 삭제 (No 127). 과거 탐지 근거 보존을 위해 행은 남긴다."""
    rule = _find(conn, rule_id, lock=True)
    before = to_response(rule)
    conn.execute(
        "UPDATE detection_rule SET deleted_at = now(), is_active = FALSE, updated_by = %s, updated_at = now() WHERE rule_id = %s",
        (current_user_id(conn), rule_id),
    )
    audit(conn, MENU, AUDIT_DELETE, TABLE, rule_id, before, None, f"탐지 규칙 삭제: {rule['name']}")


def _params(v):
    return {
        "name": v["name"],
        "description": v["description"],
        "detect_method": v["detect_method"],
        "log_type_code": v["log_type_code"],
        "event_type_code": v["event_type_code"],
        "condition_expr": jsonb({"all": v["conditions"]}),
        "group_by": v["group_by"],
        "time_window_sec": v["time_window_sec"],
        "threshold_count": v["threshold_count"],
        "severity": v["severity"],
        "suppress_sec": v["suppress_sec"],
        "exceptions": jsonb(v["exceptions"]),
        "mitre_technique": v["mitre_technique"],
    }


# ───────────── 입력 검증 (길이 제한은 명세서 컬럼 길이와 같다) ─────────────

def _int(value, message):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ApiError.bad_request(message)
    try:
        f = float(value)
    except (TypeError, ValueError):
        raise ApiError.bad_request(message) from None
    if f != int(f):
        raise ApiError.bad_request(message)
    return int(f)


def _str(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApiError.bad_request("입력값을 확인하세요.")
    return value


def _validate(conn, req):
    """API 요청 본문(camelCase)을 검증해 저장할 값(snake_case)으로 바꾼다."""
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")

    name = blank_to_none(_str(req.get("name")))
    if name is None:
        raise ApiError.bad_request("규칙 이름은 필수입니다.")
    if len(name) > 100:
        raise ApiError.bad_request("규칙 이름은 100자 이하로 입력하세요.")
    description = blank_to_none(_str(req.get("description")))
    if description and len(description) > 500:
        raise ApiError.bad_request("설명은 500자 이하로 입력하세요.")
    method = req.get("detect_method")
    if method not in DETECT_METHODS:
        raise ApiError.bad_request("탐지 방식을 선택하세요.")
    severity = req.get("severity")
    if severity not in SEVERITIES:
        raise ApiError.bad_request("위험 등급을 선택하세요.")
    window = _int(req.get("time_window_sec"), "시간 창은 정수로 입력하세요.")
    if window is not None and window <= 0:
        raise ApiError.bad_request("시간 창은 1초 이상이어야 합니다.")
    threshold = _int(req.get("threshold_count"), "임계 횟수는 정수로 입력하세요.")
    if threshold is not None and threshold <= 0:
        raise ApiError.bad_request("임계 횟수는 1 이상이어야 합니다.")
    suppress = _int(req.get("suppress_sec"), "중복 억제 시간은 정수로 입력하세요.")
    if suppress is not None and suppress < 0:
        raise ApiError.bad_request("중복 억제 시간은 0 이상이어야 합니다.")
    # 영역5 보강(L5): 억제 시간 상한 (너무 길면 같은 그룹 키의 탐지가 사실상 꺼진다)
    suppress_max = int(settings.get(conn, "detect.suppress_max_sec"))
    if suppress is not None and suppress > suppress_max:
        raise ApiError.bad_request(f"중복 억제 시간은 {suppress_max}초 이하로 입력하세요.")
    mitre = blank_to_none(_str(req.get("mitre_technique")))
    if mitre and len(mitre) > 20:
        raise ApiError.bad_request("ATT&CK 기법은 20자 이하로 입력하세요.")

    log_type = blank_to_none(_str(req.get("log_type_code")))
    event_type = blank_to_none(_str(req.get("event_type_code")))
    if log_type and not conn.execute("SELECT 1 FROM log_type WHERE log_type_code = %s", (log_type,)).fetchone():
        raise ApiError.bad_request(f"알 수 없는 로그 유형입니다: {log_type}")
    if event_type and not conn.execute(
            "SELECT 1 FROM event_type WHERE event_type_code = %s", (event_type,)).fetchone():
        raise ApiError.bad_request(f"알 수 없는 이벤트 유형입니다: {event_type}")
    group_by = blank_to_none(_str(req.get("group_by")))
    if group_by and group_by not in GROUP_LABELS:
        raise ApiError.bad_request("그룹 기준은 SOURCE_IP, USER_ACCOUNT, TARGET 중 하나여야 합니다.")

    conditions = req.get("conditions") or []
    if not isinstance(conditions, list):
        raise ApiError.bad_request("입력값을 확인하세요.")
    # 영역5 보강(L5): 조건 개수 상한 (이벤트마다 모든 조건을 평가하므로)
    conditions_max = int(settings.get(conn, "detect.rule_conditions_max"))
    if len(conditions) > conditions_max:
        raise ApiError.bad_request(f"조건은 {conditions_max}개 이하로 입력하세요.")
    conditions = [_validate_condition(conn, c) for c in conditions]

    threshold_method = method == "THRESHOLD"
    if threshold_method:
        # 명세서 CHECK: THRESHOLD 이면 time_window_sec > 0 AND threshold_count > 0 AND group_by IS NOT NULL
        if group_by is None:
            raise ApiError.bad_request("반복 행위 탐지는 그룹 기준이 필요합니다.")
        if window is None:
            raise ApiError.bad_request("시간 창을 입력하세요.")
        if threshold is None:
            raise ApiError.bad_request("임계 횟수를 입력하세요.")
        # 영역5 보강(L5): 시간 창이 길수록 탐지 1회에 읽는 이벤트가 늘어난다
        window_max = int(settings.get(conn, "detect.time_window_max_sec"))
        if window > window_max:
            raise ApiError.bad_request(f"시간 창은 {window_max}초 이하로 입력하세요.")
        # 영역5 보강(L5): 유형 조건이 없으면 시간 창 안의 모든 이벤트를 읽게 된다
        if event_type is None and log_type is None:
            raise ApiError.bad_request("반복 행위 탐지는 이벤트 유형 또는 로그 유형 중 하나가 필요합니다.")
    elif event_type is None and not conditions:
        raise ApiError.bad_request("조건 기반 탐지는 이벤트 유형 또는 조건이 하나 이상 필요합니다.")

    exceptions = req.get("exceptions")
    if exceptions is not None:
        if not isinstance(exceptions, dict):
            raise ApiError.bad_request("입력값을 확인하세요.")
        for key, values in exceptions.items():
            if not is_valid_field(key) or key in ("event_time", "message"):
                raise ApiError.bad_request(f"예외 조건에 쓸 수 없는 필드입니다: {key}")
            if values is not None and not (isinstance(values, list) and all(isinstance(x, str) for x in values)):
                raise ApiError.bad_request("예외 조건 값은 문자열 목록이어야 합니다.")

    return {
        "name": name,
        "description": description,
        "detect_method": method,
        "log_type_code": log_type,
        "event_type_code": event_type,
        "conditions": conditions,
        "group_by": group_by,
        "time_window_sec": window if threshold_method else None,
        "threshold_count": threshold if threshold_method else None,
        "severity": severity,
        "suppress_sec": suppress or 0,
        "exceptions": clean_exceptions(exceptions),
        "mitre_technique": mitre,
    }


def _validate_condition(conn, c):   # 영역5 보강: 설정값(상한) 조회용 conn
    if not isinstance(c, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    field = blank_to_none(_str(c.get("field")))
    op = blank_to_none(_str(c.get("op")))
    value = c.get("value")
    if field is None:
        raise ApiError.bad_request("조건 필드를 입력하세요.")
    if op is None:
        raise ApiError.bad_request("조건 연산자를 선택하세요.")
    if not is_valid_field(field):
        raise ApiError.bad_request(f"지원하지 않는 조건 필드입니다: {field}")
    if op not in OPS:
        raise ApiError.bad_request(f"지원하지 않는 연산자입니다: {op}")
    hour_op = op in HOUR_OPS
    if hour_op != (field == "event_time"):
        raise ApiError.bad_request("발생 시각(event_time)은 시각 범위 연산자로만 비교할 수 있습니다.")
    if field == "message" and op not in MESSAGE_OPS:
        raise ApiError.bad_request("원문(message)은 '포함' 또는 '정규식'으로만 비교할 수 있습니다.")

    if op == "in":
        if not isinstance(value, list) or not value:
            raise ApiError.bad_request("'목록 중 하나'는 값이 하나 이상 필요합니다.")
        # 영역5 보강(L5): 목록 길이 상한
        in_max = int(settings.get(conn, "detect.in_list_max"))
        if len(value) > in_max:
            raise ApiError.bad_request(f"'목록 중 하나'의 값은 {in_max}개 이하로 입력하세요.")
        return {"field": field, "op": op, "value": value}

    text = as_text(value)
    if text is None:
        raise ApiError.bad_request(f"조건 값을 입력하세요: {field}")
    if op == "regex":
        # 영역5 보강(H1): 길이 상한 · 중첩 반복(ReDoS) 거절. 실행 시간 제한은 탐지 엔진(코더 A)이 따로 건다
        regex_max = int(settings.get(conn, "detect.regex_max_len"))
        if len(text) > regex_max:
            raise ApiError.bad_request(f"정규식은 {regex_max}자 이하로 입력하세요.")
        try:
            re.compile(text)
        except re.error:
            raise ApiError.bad_request(f"정규식 형식 오류: {text}") from None
        if dangerous_regex(text):
            raise ApiError.bad_request(DANGEROUS_REGEX)
    if (hour_op or op.endswith("between")) and not RANGE.fullmatch(text):
        raise ApiError.bad_request('범위는 "9-18" 형식으로 입력하세요.')
    if hour_op or op.endswith("between"):
        # 영역5 보강(L4): 범위 순서 · 시각 범위 (뒤집힌 범위는 항상 거짓/참이 돼 규칙이 의미 없어진다)
        lo, hi = (int(x) for x in RANGE.fullmatch(text).groups())
        if hour_op and not 0 <= lo < hi <= 24:
            raise ApiError.bad_request("시각 범위는 0 이상 24 이하이고 시작이 끝보다 작아야 합니다. 예: 9-18")
        if not hour_op and not lo < hi:
            raise ApiError.bad_request("범위는 시작이 끝보다 작아야 합니다.")
    return {"field": field, "op": op, "value": value}


# 영역5 보강(H1): 위험한 정규식(재앙적 역추적) 판별 — 휴리스틱.
# 무제한 반복(* · + · {n,}) 안에 (1) 또 다른 반복(최대 2회 이상)이 있거나 (2) 빈 선택지 · 첫 요소가 같은 선택지가 있으면 거절.
# 예: (a+)+, (a*)*, (a+)*, (a{2,})+, (a|a)*, (a|aa)+. 패턴 문자열 대신 정규식 구문 분석 결과(sre_parse)를 본다.
# 한계: 완벽하지 않다. 겹치는 문자 집합의 선택지, 유한하지만 큰 반복({1,1000}) 안의 반복, 역참조 등은 놓칠 수 있고,
# 일부 안전한 패턴(첫 글자만 같은 선택지 등)을 거절할 수 있다. 실행 쪽 시간 제한(코더 A)과 함께 쓴다.
_REPEATS = {_sre_parse.MAX_REPEAT, _sre_parse.MIN_REPEAT}
if hasattr(_sre_parse, "POSSESSIVE_REPEAT"):
    _REPEATS.add(_sre_parse.POSSESSIVE_REPEAT)
# 3.11+: 원자 그룹 (?>...) . 값(av)이 곧 하위 패턴이다. 안 들여다보면 (?>(a+)+b) 를 놓친다
_ATOMIC = getattr(_sre_parse, "ATOMIC_GROUP", object())


def dangerous_regex(pattern):
    try:
        tree = _sre_parse.parse(pattern)
    except Exception:   # re.compile 이 통과한 뒤라 드묾. 판별할 수 없으면 실행 쪽 제한에 맡긴다
        return False
    return _walk(list(tree), False)


def _children(op, av):
    if op == _sre_parse.SUBPATTERN:
        return [av[-1]]
    if op == _ATOMIC:
        return [av]
    if op == _sre_parse.BRANCH:
        return av[1]
    if op in (_sre_parse.ASSERT, _sre_parse.ASSERT_NOT):
        return [av[1]]
    if op == _sre_parse.GROUPREF_EXISTS:
        return [x for x in av[1:] if x is not None]
    return []


def _walk(items, inside_unbounded):
    for op, av in items:
        if op in _REPEATS:
            if inside_unbounded and av[1] > 1:
                return True                       # 무제한 반복 안의 반복
            unbounded = av[1] == _sre_parse.MAXREPEAT
            if unbounded and _ambiguous_branch(list(av[2])):
                return True
            if _walk(list(av[2]), inside_unbounded or unbounded):
                return True
            continue
        if op == _sre_parse.BRANCH and inside_unbounded and _ambiguous(av[1]):
            return True
        for child in _children(op, av):
            if _walk(list(child), inside_unbounded):
                return True
    return False


def _ambiguous(alternatives):
    alts = [list(a) for a in alternatives]
    if any(not a for a in alts):
        return True    # 빈 선택지: (a|a)* · (a|aa)+ 는 공통 접두어가 앞으로 빠지면서 빈 선택지가 남는다
    firsts = [repr(a[0]) for a in alts]
    return len(set(firsts)) != len(firsts)


def _ambiguous_branch(items):
    """반복 대상 바로 안(그룹 포함)의 선택지가 모호한지."""
    for op, av in items:
        if op == _sre_parse.BRANCH and _ambiguous(av[1]):
            return True
        if op == _sre_parse.SUBPATTERN and _ambiguous_branch(list(av[-1])):
            return True
        if op == _ATOMIC and _ambiguous_branch(list(av)):
            return True
    return False


if __name__ == "__main__":   # 자가 확인: python -m services.rules
    bad = [r"(a+)+", r"(a*)*", r"(a+)*", r"(a{2,})+", r"(a|a)*", r"(a|aa)+", r"(.*a)+", r"(?:x+y?)+",
           r"((ab)+)*", r"(\d+\s?)+$", r"(a|b|ab)*c"]
    if hasattr(_sre_parse, "ATOMIC_GROUP"):   # 3.11+ 문법
        bad += [r"(?>(a+)+b)", r"((?>a|a))*"]
    good = [r"\d+\s+\w+", r"(\d{1,3}\.){3}\d{1,3}", r"(a|b)*c", r"^Failed password for (invalid user )?\S+",
            r"(ab|ac)+", r"[a-z]+@[a-z]+", r"(?:GET|POST) /admin", r"sudo: .* COMMAND=/bin/(ba)?sh"]
    for p in bad:
        assert dangerous_regex(p), p
    for p in good:
        assert not dangerous_regex(p), p
    print("ok")


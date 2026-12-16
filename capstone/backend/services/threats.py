"""탐지 결과 생성 (WBS 5.2.3) · 조회 (WBS 5.3).

기능-테이블 매핑 '탐지 실행 · 결과': C threat_event · threat_event_link / U normalized_event(severity)
"""
import re

from database.db import jsonb
from . import alerts, events, summary
from .common import SEVERITIES, ApiError, KST, iso, max_severity, now_utc, truncate
from .common import MASK_USER_EVENT_TYPES, VIEWER_EXTRA_KEYS, can_see_raw, mask_event_fields   # 영역5 보강(M4)

MAX_LINKS = 500     # 위협 1건에 연결하는 근거 이벤트 최대 수 (대량 공격 시 링크 폭증 방지)
DETAIL_LOGS = 3     # 상세 화면에 보여줄 관련 로그 수 (RulesPage: 최근 3건)


def create(conn, rule, group_key, matched, alert_title, evidence, event_count=None, first_event_time=None):
    """조건 충족 시 위협 이벤트 생성 (No 136).

    threat_event 저장 → threat_event_link 로 관련 로그 연결 → normalized_event.severity 반영 → 경보 생성 연계.
    evidence: {"cond": 조건 요약, "observed": 관측값, ...} (명세서 예시 형식, 탐지 당시 조건 스냅샷)
    보안점검(창 전체 읽기): matched 가 최근 일부만일 때 event_count · first_event_time 으로 전체 수 · 처음 시각을 받는다.
    """
    ordered = sorted(matched, key=lambda e: e["event_time"])
    last = ordered[-1]
    first_time = first_event_time or ordered[0]["event_time"]
    severity = rule["severity"]

    # threat_no = EVT-yyyyMMdd(KST)-시퀀스 (명세서 예: EVT-20261020-0412)
    threat_id = conn.execute(
        "SELECT nextval(pg_get_serial_sequence('threat_event', 'threat_id')) AS id").fetchone()["id"]
    threat_no = f"EVT-{now_utc().astimezone(KST):%Y%m%d}-{threat_id:04d}"

    conn.execute(
        """
        INSERT INTO threat_event (threat_id, threat_no, rule_id, rule_version, first_event_time, last_event_time,
                                  group_key, source_ip, user_account, target_id, log_type_code, event_count,
                                  severity, original_severity, evidence)
        OVERRIDING SYSTEM VALUE
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::inet, %s, %s, %s, %s, %s, %s, %s)
        """,
        (threat_id, threat_no, rule["rule_id"], rule["version"], first_time, last["event_time"],
         truncate(group_key, 200), last["source_ip"], last["user_account"], last["target_id"],
         rule["log_type_code"] or last["log_type_code"], event_count or len(ordered), severity, severity, jsonb(evidence)))

    # 최근 이벤트 위주로 연결
    _link(conn, threat_id, ordered[-MAX_LINKS:], severity)

    alerts.create_from_threat(conn, threat_id, severity, alert_title)
    summary.fill_safe(conn, threat_id)   # 영역 4: 3줄 요약 (No 95–96), 탐지 때 한 번. 실패해도 탐지는 계속
    return threat_id


def _link(conn, threat_id, to_link, severity):
    """threat_event_link 로 관련 로그 연결 + 정규화 이벤트에 검색용 위험 등급 반영 (원천은 threat_event.severity)."""
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO threat_event_link (threat_id, event_id, event_time, raw_log_id) VALUES (%s, %s, %s, %s)"
            " ON CONFLICT (threat_id, event_id) DO NOTHING",
            [(threat_id, e["event_id"], e["event_time"], e["raw_log_id"]) for e in to_link])
    for e in to_link:
        merged = max_severity(e["severity"], severity)
        if merged != e["severity"]:
            events.update_severity(conn, e["event_id"], e["event_time"], merged)
            e["severity"] = merged


def attach(conn, threat_id, matched, severity, newer_only=False):
    """중복 억제 시간 안에 다시 일치한 이벤트를 기존 위협에 붙인다 (새 위협 · 경보는 만들지 않고 경보 상태도 그대로).

    이미 연결된 이벤트는 빼고, newer_only(반복 행위 탐지: 창 이벤트가 앞 회차와 겹침)면 기존 마지막 시각 이후 것만 센다.
    event_count 는 붙인 수만큼 늘리고, 연결은 위협당 MAX_LINKS 건까지. 저장된 3줄 요약(건수 · 기간 포함)은 비워서
    상세를 열 때 다시 만든다 (summary.fill_safe). 붙인 이벤트 수를 돌려준다.
    """
    t = conn.execute("SELECT last_event_time FROM threat_event WHERE threat_id = %s", (threat_id,)).fetchone()
    linked = {r["event_id"] for r in conn.execute(
        "SELECT event_id FROM threat_event_link WHERE threat_id = %s AND event_id = ANY(%s)",
        (threat_id, [e["event_id"] for e in matched])).fetchall()}
    new = sorted((e for e in matched if e["event_id"] not in linked
                  and not (newer_only and e["event_time"] <= t["last_event_time"])), key=lambda e: e["event_time"])
    if not new:
        return 0
    room = MAX_LINKS - events.count_links(conn, threat_id)
    if room > 0:
        _link(conn, threat_id, new[-room:], severity)
    conn.execute(
        """
        UPDATE threat_event SET event_count = event_count + %s,
               first_event_time = LEAST(first_event_time, %s), last_event_time = GREATEST(last_event_time, %s),
               flow_summary = NULL, summary_generated_at = NULL
         WHERE threat_id = %s
        """, (len(new), new[0]["event_time"], new[-1]["event_time"], threat_id))
    # 반복이 붙은 시각을 남긴다 (상태 · 오탐 여부는 그대로)
    conn.execute("UPDATE alert SET updated_at = now() WHERE threat_id = %s", (threat_id,))
    return len(new)


def already_linked(conn, rule_id, event_id):
    """이 이벤트가 이미 이 규칙의 위협 이벤트 근거로 연결돼 있는지 (재기동 후 재처리 시 중복 방지)."""
    return conn.execute(
        """
        SELECT EXISTS (SELECT 1 FROM threat_event_link l JOIN threat_event t ON t.threat_id = l.threat_id
                        WHERE l.event_id = %s AND t.rule_id = %s) AS b
        """, (event_id, rule_id)).fetchone()["b"]


def detected_since(conn, rule_id, group_key, since):
    """같은 규칙 · 같은 그룹 키로 since 이후의 이벤트까지 이미 탐지했는지 (중복 억제 · 재처리 중복 방지)."""
    return conn.execute(
        """
        SELECT EXISTS (SELECT 1 FROM threat_event
                        WHERE rule_id = %s AND group_key IS NOT DISTINCT FROM %s::varchar
                          -- 보안점검 H2: 원문 시각이 미래(위조)여도 탐지 시각 이후 이벤트까지 덮은 것으로 치지 않음
                          AND LEAST(last_event_time, detected_at) >= %s) AS b
        """, (rule_id, truncate(group_key, 200), since)).fetchone()["b"]


def suppressing(conn, rule_id, group_key, since):
    """detected_since 와 같은 조건에 맞는 가장 최근 위협 ID (없으면 None). 중복 억제 시 새 이벤트를 붙일 대상.
    그 위협의 경보가 이미 처리 완료(RESOLVED)면 None → 억제 시간 안이어도 새 위협 · 경보를 만든다 (다시 알림).
    경보가 없는 위협(경보 정책 미충족)은 그대로 붙인다."""
    row = conn.execute(
        """
        SELECT t.threat_id, a.status FROM threat_event t
          LEFT JOIN alert a ON a.threat_id = t.threat_id
         WHERE t.rule_id = %s AND t.group_key IS NOT DISTINCT FROM %s::varchar
           AND LEAST(t.last_event_time, t.detected_at) >= %s
         ORDER BY t.detected_at DESC, t.threat_id DESC LIMIT 1
        """, (rule_id, truncate(group_key, 200), since)).fetchone()
    return None if row is None or row["status"] == "RESOLVED" else row["threat_id"]


# ───────────── 조회 ─────────────

_SELECT = """
    SELECT t.*, r.name AS rule_name, r.group_by, r.event_type_code AS rule_event_type
      FROM threat_event t
      LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
"""


def search(conn, rule_id=None, severity=None, page=0, size=50):
    if severity is not None and severity not in SEVERITIES:
        raise ApiError.bad_request(f"알 수 없는 위험 등급입니다: {severity}")
    page, size = max(page, 0), min(max(size, 1), 200)
    clauses, args = [], []
    if rule_id is not None:
        clauses.append("t.rule_id = %s")
        args.append(rule_id)
    if severity is not None:
        clauses.append("t.severity = %s")
        args.append(severity)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM threat_event t{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"{_SELECT}{where} ORDER BY t.detected_at DESC, t.threat_id DESC LIMIT %s OFFSET %s",
        [*args, size, page * size]).fetchall()
    show = can_see_raw(conn)   # 영역5 보강(M4)
    return {"content": [_to_item(r, show) for r in rows], "total": total, "page": page, "size": size}


def detail(conn, threat_id, log_limit=DETAIL_LOGS):
    """탐지 근거 및 관련 로그 (No 141)."""
    t = conn.execute(f"{_SELECT} WHERE t.threat_id = %s", (threat_id,)).fetchone()
    if t is None:
        raise ApiError.not_found("위협 이벤트")

    a = conn.execute("SELECT alert_id, alert_no, status, is_false_positive FROM alert WHERE threat_id = %s",
                     (threat_id,)).fetchone()
    alert_ref = None if a is None else {
        "alert_id": a["alert_id"], "alert_no": a["alert_no"],
        "status": a["status"], "is_false_positive": a["is_false_positive"],
    }
    # 영역5 보강(M4): 원문 · 민감 필드는 원문 열람 역할(ADMIN · ANALYST)만. 판정은 영역 3 과 같은 can_see_raw
    show = can_see_raw(conn)
    logs = [{
        "event_id": r["event_id"],
        "event_time": iso(r["event_time"]),
        "event_type_code": r["event_type_code"],
        "host_name": r["host_name"],
        "source_ip": r["source_ip"],
        "user_account": r["user_account"],
        "raw_message": r["raw_message"] if show else None,  # raw_log.raw_message 원문
        "masked": not show,   # 영역5 보강(M4)
    } for r in events.related_logs(conn, threat_id, log_limit)]
    if not show:
        logs = [mask_event_fields(x) for x in logs]   # 영역5 보강(M4): 로그인 실패 계열 계정 숨김

    evidence = t["evidence"] if isinstance(t["evidence"], dict) else None
    observed = None if evidence is None else evidence.get("observed")
    cond = None if evidence is None else evidence.get("cond")
    cond_masked = False
    if not show and cond is not None:
        # 보안점검(VIEWER 가림): 조건 값에도 계정 · 원문 조각이 있을 수 있다. 탐지 때 만든 가린 요약(cond_viewer)을 쓰고,
        # 그게 없는 예전 행은 민감 필드가 보이면 통째로 숨긴다
        viewer = evidence.get("cond_viewer")
        cond_masked = viewer != cond if viewer is not None else _sensitive_cond(cond)
        cond = viewer if viewer is not None else (None if cond_masked else cond)
    # 영역5 보강(M4): 관측값은 조건 필드의 실제 값(user_account=… · extra.COMMAND=…)이라 원문 조각이 담길 수 있다
    observed_masked = not show and observed is not None and _sensitive_observed(observed)
    return {
        "threat": _to_item(t, show),
        "rule_version": t["rule_version"],
        "original_severity": t["original_severity"],
        "first_event_time": iso(t["first_event_time"]),
        "last_event_time": iso(t["last_event_time"]),
        "evidence": None if evidence is None else {"cond": cond, "cond_masked": cond_masked,   # 보안점검
                                                   "observed": None if observed_masked else observed,
                                                   "observed_masked": observed_masked},   # 영역5 보강(M4)
        "alert": alert_ref,
        "linked_log_count": events.count_links(conn, threat_id),
        # 영역 8: 보관 기간 정리로 원본이 지워진 근거 이벤트 수 (연결은 남는다 → 화면에 '보관 기간 경과로 삭제됨')
        "purged_log_count": events.count_purged_links(conn, threat_id),
        "logs": logs,
    }


def sensitive_field(field):
    """영역5 보강(M4): VIEWER 에게 값을 숨기는 필드 — 계정 · 허용 목록 밖 extra."""
    field = field or ""
    return field in ("user_account", "message") or (field.startswith("extra.") and field[len("extra."):] not in VIEWER_EXTRA_KEYS)


def _sensitive_observed(text):
    """영역5 보강(M4): 관측값에 계정 · 허용 목록 밖 extra 값이 들어 있는지 (있으면 원문 열람 역할에게만)."""
    return any(sensitive_field(part.split("=", 1)[0]) for part in text.split(", "))


def _sensitive_cond(text):
    """보안점검: 예전 근거(cond_viewer 없음)의 조건 요약에 민감 필드가 나오는지."""
    return any(sensitive_field(w) for w in re.findall(r"(?:user_account|extra\.[\w.-]+)", text))


def mask_group_key(group_by, event_type_code):
    """영역5 보강(M4): 계정 기준 그룹 키(계정@호스트)는 로그인 실패 계열 규칙이면 잘못 친 비밀번호일 수 있다.
    규칙의 이벤트 유형을 모르면(NULL) 숨긴다(fail-closed)."""
    return group_by == "USER_ACCOUNT" and (event_type_code is None or event_type_code in MASK_USER_EVENT_TYPES)


def _masked_group_key(t, show):
    """보안점검(VIEWER 가림): 탐지 때 근거에 남긴 mask_group_key 와 지금 규칙 기준 중 하나라도 숨기라면 숨긴다
    (규칙이 나중에 바뀌어도 탐지 당시 판단이 유지되고, 플래그가 없는 예전 행은 지금 규칙 기준)."""
    if show:
        return False
    stored = t["evidence"].get("mask_group_key") if isinstance(t["evidence"], dict) else None
    return stored is True or mask_group_key(t["group_by"], t["rule_event_type"])


def _to_item(t, show=True):
    """탐지된 위협 목록 한 줄 (No 139: 탐지 시각, 규칙, 위험 등급)."""
    masked = _masked_group_key(t, show)   # 영역5 보강(M4)
    return {
        "threat_id": t["threat_id"],
        "threat_no": t["threat_no"],
        "detected_at": iso(t["detected_at"]),
        "rule_id": t["rule_id"],
        "rule_name": t["rule_name"],
        "group_key": None if masked else t["group_key"],
        "group_key_masked": masked,   # 영역5 보강(M4)
        "severity": t["severity"],
        "event_count": t["event_count"],
    }

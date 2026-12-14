"""4. 로그 분석 및 위험 등급 관리 (기능정의서 No 86–116).

분석 결과 목록 · 상세(3줄 요약) · 연관 이벤트 · 위험 등급 재정의(요청 → ADMIN 승인/반려 · 요청자 취소).
기능-테이블 매핑: R threat_event · normalized_event / C·U severity_override / U threat_event · alert(severity) · C alert_history
"""
from psycopg import errors

from . import alerts, detect, events, rules, settings, summary, threats
from .common import (SEVERITIES, ApiError, audit, can_see_raw, current_user, iso, mask_event_fields,
                     require_admin, require_writable)

MENU = "로그 분석 · 위험 등급"
STATUSES = ("PENDING", "APPROVED", "REJECTED", "CANCELED")
# severity_override.reason · process_comment DDL 길이와 같아야 함 (테스트가 검증). 설정이 없을 때 쓰는 값
REASON_KEY, REASON_DEFAULT = "analysis.override_reason_max", 500
COMMENT_KEY, COMMENT_DEFAULT = "analysis.override_comment_max", 500


# ───────────── 분석 결과 목록 (No 112–116) ─────────────

_LIST_FROM = """
      FROM threat_event t
      LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
      LEFT JOIN alert a ON a.threat_id = t.threat_id
      -- 규칙에 이벤트 유형이 없으면(여러 유형 조건) 연결된 최근 이벤트의 유형
      LEFT JOIN LATERAL (
            SELECT ne.event_type_code FROM threat_event_link l
              JOIN normalized_event ne ON ne.event_id = l.event_id AND ne.event_time = l.event_time
             WHERE l.threat_id = t.threat_id AND r.event_type_code IS NULL
             ORDER BY l.event_time DESC LIMIT 1) le ON true
      LEFT JOIN event_type et ON et.event_type_code = coalesce(r.event_type_code, le.event_type_code)
      -- 어디서 나왔나: 로그를 보낸 수집 대상 + 최근 근거 이벤트의 호스트명(Syslog 헤더)
      LEFT JOIN collect_target ct ON ct.target_id = t.target_id
      LEFT JOIN LATERAL (
            SELECT ne.host_name FROM threat_event_link l
              JOIN normalized_event ne ON ne.event_id = l.event_id AND ne.event_time = l.event_time
             WHERE l.threat_id = t.threat_id
             ORDER BY l.event_time DESC LIMIT 1) lh ON true
"""


def search(conn, start, end, log_type=None, severity=None, page=0, size=50):
    if severity is not None and severity not in SEVERITIES:
        raise ApiError.bad_request(f"알 수 없는 위험 등급입니다: {severity}")
    clauses, args = ["t.detected_at >= %s", "t.detected_at < %s"], [start, end]
    if log_type:
        clauses.append("t.log_type_code = %s")
        args.append(log_type)
    if severity:
        clauses.append("t.severity = %s")
        args.append(severity)
    where = " WHERE " + " AND ".join(clauses)
    total = conn.execute(f"SELECT count(*) AS n FROM threat_event t{where}", args).fetchone()["n"]
    rows = _rows(conn, f"{where} ORDER BY t.detected_at DESC, t.threat_id DESC LIMIT %s OFFSET %s",
                 [*args, size, page * size])
    show = can_see_raw(conn)
    return {"content": [_item(r, show) for r in rows], "total": total, "page": page, "size": size}


def _rows(conn, tail, args):
    return conn.execute(
        f"""
        SELECT t.*, host(t.source_ip) AS ip, r.name AS rule_name, r.group_by, r.event_type_code AS rule_event_type,
               et.event_type_code, et.name AS event_type_name, a.alert_id, a.alert_no,
               ct.name AS target_name, host(ct.ip_address) AS target_ip, lh.host_name,
               EXISTS (SELECT 1 FROM severity_override o
                        WHERE o.threat_id = t.threat_id AND o.status = 'PENDING') AS has_pending_override,
               {summary.HAS_MASK_TYPE_SQL}
        {_LIST_FROM}{tail}
        """, args).fetchall()


def _item(t, show):
    group_masked = threats._masked_group_key(t, show)
    user_masked = not show and t["user_account"] is not None and summary.account_masked(t)   # 보안점검 3: 목록 · 상세 · 요약 공용
    return {
        "threat_id": t["threat_id"],
        "threat_no": t["threat_no"],
        "detected_at": iso(t["detected_at"]),
        "first_event_time": iso(t["first_event_time"]),
        "last_event_time": iso(t["last_event_time"]),
        "rule_id": t["rule_id"],
        "rule_name": t["rule_name"],
        "event_type_code": t["event_type_code"],
        "event_type_name": t["event_type_name"],
        "log_type_code": t["log_type_code"],
        "severity": t["severity"],
        "event_count": t["event_count"],
        "source_ip": t["ip"],
        "target_id": t["target_id"],
        "target_name": t["target_name"],
        "target_ip": t["target_ip"],
        "host_name": t["host_name"],
        "user_account": None if user_masked else t["user_account"],
        "user_masked": user_masked,
        "group_key": None if group_masked else t["group_key"],
        "group_key_masked": group_masked,
        "alert_id": t["alert_id"],
        "alert_no": t["alert_no"],
        "has_pending_override": t["has_pending_override"],
    }


# ───────────── 상세 (No 95–96 3줄 요약) ─────────────

def detail(conn, threat_id, log_limit=threats.DETAIL_LOGS):
    out = threats.detail(conn, threat_id, log_limit)   # 없으면 404
    summary.fill_safe(conn, threat_id)   # 요약이 없는 예전 위협만 이번에 만든다 (실패하면 summary=None)
    (t,) = _rows(conn, " WHERE t.threat_id = %s", (threat_id,))
    show = can_see_raw(conn)
    # 바로 열기(딥 링크)도 목록 한 줄 필드가 필요하다 → threat 에 목록 항목을 합친다 (기존 키 값은 같다)
    return out | {"threat": out["threat"] | _item(t, show), "summary": summary.lines(t, show),
                  "overrides": overrides_of(conn, threat_id)}


# ───────────── 연관 이벤트 (No 92–94) ─────────────

def related(conn, threat_id, by, size):
    if by not in ("ip", "user"):
        raise ApiError.bad_request("by 는 ip 또는 user 입니다.")
    show = can_see_raw(conn)
    if by == "user" and not show:
        # 가린 계정 값을 결과로 추측할 수 없게 (영역 3 /api/logs/events 의 user 검색과 같음)
        raise ApiError(403, "사용자 계정 기준 연관 이벤트는 분석가 이상만 볼 수 있습니다")
    t = conn.execute("SELECT *, host(source_ip) AS ip FROM threat_event WHERE threat_id = %s",
                     (threat_id,)).fetchone()
    if t is None:
        raise ApiError.not_found("위협 이벤트")
    value = t["ip"] if by == "ip" else t["user_account"]
    if value is None:
        raise ApiError.bad_request("이 위협에는 출발지 IP가 없습니다." if by == "ip" else "이 위협에는 계정 정보가 없습니다.")
    start, end = summary.window(conn, t)
    cond = "e.source_ip = %s::inet" if by == "ip" else "e.user_account = %s"
    where = f" WHERE e.event_time >= %s AND e.event_time <= %s AND {cond}"
    args = [start, end, value]
    total = conn.execute(f"SELECT count(*) AS n FROM normalized_event e{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"""
        SELECT e.event_id, e.event_time, e.event_type_code, et.name AS event_type_name, e.severity,
               e.target_id, ct.name AS target_name, e.host_name, host(e.source_ip) AS source_ip, e.user_account
          FROM normalized_event e
          JOIN event_type et ON et.event_type_code = e.event_type_code
          JOIN collect_target ct ON ct.target_id = e.target_id{where}
         ORDER BY e.event_time DESC, e.event_id DESC LIMIT %s
        """, [*args, size]).fetchall()
    content = [r | {"event_time": iso(r["event_time"])} for r in rows]
    return {"by": by, "from": iso(start), "to": iso(end), "total": total, "size": size,
            "content": content if show else [mask_event_fields(r) for r in content]}


# ───────────── 위험 등급 재정의 (No 97–111) ─────────────

_OV_SELECT = """
    SELECT o.*, t.threat_no, ru.login_id AS requested_login, pu.login_id AS processed_login
      FROM severity_override o
      JOIN threat_event t ON t.threat_id = o.threat_id
      JOIN admin_user ru ON ru.user_id = o.requested_by
      LEFT JOIN admin_user pu ON pu.user_id = o.processed_by
"""


def _override(o, user, show):
    """show = can_see_raw. 보안점검 2: VIEWER 에게는 사유 · 의견(자유 입력) · 요청자 · 처리자 로그인 ID 를 숨긴다."""
    pending = o["status"] == "PENDING"
    uid, role = (user["user_id"], user["role"]) if user else (None, None)
    return {
        "override_id": o["override_id"],
        "threat_id": o["threat_id"],
        "threat_no": o["threat_no"],
        "from_severity": o["from_severity"],
        "to_severity": o["to_severity"],
        "reason": o["reason"] if show else None,
        "reason_masked": not show,
        "status": o["status"],
        "requested_by": o["requested_login"] if show else None,
        "requested_at": iso(o["requested_at"]),
        "processed_by": o["processed_login"] if show else None,
        "processed_at": iso(o["processed_at"]),
        "process_comment": o["process_comment"] if show else None,
        "comment_masked": not show and o["process_comment"] is not None,
        "actor_masked": not show,
        "can_process": pending and role == "ADMIN" and uid != o["requested_by"],
        "can_cancel": pending and role in ("ADMIN", "ANALYST") and uid == o["requested_by"],
    }


def overrides_of(conn, threat_id):
    user, show = current_user(conn), can_see_raw(conn)
    rows = conn.execute(f"{_OV_SELECT} WHERE o.threat_id = %s ORDER BY o.requested_at DESC, o.override_id DESC",
                        (threat_id,)).fetchall()
    return [_override(r, user, show) for r in rows]


def override_list(conn, status, page, size):
    if status not in (*STATUSES, "ALL"):
        raise ApiError.bad_request(f"알 수 없는 처리 상태입니다: {status}")
    where, args = ("", []) if status == "ALL" else (" WHERE o.status = %s", [status])
    total = conn.execute(f"SELECT count(*) AS n FROM severity_override o{where}", args).fetchone()["n"]
    rows = conn.execute(f"{_OV_SELECT}{where} ORDER BY o.requested_at DESC, o.override_id DESC LIMIT %s OFFSET %s",
                        [*args, size, page * size]).fetchall()
    user, show = current_user(conn), can_see_raw(conn)
    return {"content": [_override(r, user, show) for r in rows], "total": total, "page": page, "size": size}


def _get_override(conn, override_id):
    row = conn.execute(f"{_OV_SELECT} WHERE o.override_id = %s", (override_id,)).fetchone()
    return _override(row, current_user(conn), can_see_raw(conn))


def _josa(word, with_batchim, without):
    """마지막 글자 받침 유무로 조사 선택 (한글이 아니면 받침 없음으로 본다)."""
    ch = word[-1]
    return with_batchim if '가' <= ch <= '힣' and (ord(ch) - 0xAC00) % 28 else without


def _limited(conn, value, key, default, label, required):
    """문자열 입력 검증: 앞뒤 공백 제거 · 필수 · 최대 길이(설정). 화면이 'N자' 를 읽으므로 문구 형식 유지."""
    if value is not None and not isinstance(value, str):
        raise ApiError.bad_request("입력값을 확인하세요.")
    value = (value or "").strip() or None
    if value is None and required:
        raise ApiError.bad_request(f"{label}{_josa(label, '을', '를')} 입력해 주세요.")
    n = settings.get_int(conn, key, default)
    if value is not None and len(value) > n:
        raise ApiError.bad_request(f"{label}{_josa(label, '은', '는')} {n}자 이하로 입력해 주세요.")
    return value


def request_override(conn, threat_id, to_severity, reason):
    """재정의 요청 (ANALYST · ADMIN). 위협 1건에 대기 중 요청 하나."""
    require_writable(conn)
    if to_severity not in SEVERITIES:
        raise ApiError.bad_request("변경할 위험 등급을 선택하세요.")
    reason = _limited(conn, reason, REASON_KEY, REASON_DEFAULT, "변경 사유", True)
    t = conn.execute("SELECT threat_no, severity FROM threat_event WHERE threat_id = %s FOR UPDATE",
                     (threat_id,)).fetchone()
    if t is None:
        raise ApiError.not_found("위협 이벤트")
    if t["severity"] == to_severity:
        raise ApiError.bad_request(f"현재 위험 등급과 같습니다: {to_severity}")
    try:
        with conn.transaction():   # savepoint: 동시 요청이 부분 유일 인덱스에 걸리면 409
            oid = conn.execute(
                """
                INSERT INTO severity_override (threat_id, from_severity, to_severity, reason, requested_by)
                VALUES (%s, %s, %s, %s, %s) RETURNING override_id
                """, (threat_id, t["severity"], to_severity, reason, current_user(conn)["user_id"])).fetchone()["override_id"]
    except errors.UniqueViolation:
        raise ApiError(409, "이 위협에는 이미 처리 대기 중인 재정의 요청이 있습니다.") from None
    after = _get_override(conn, oid)
    audit(conn, MENU, "CREATE", "severity_override", oid, None,
          {"threat_id": threat_id, "from": t["severity"], "to": to_severity, "reason": reason},
          f"위협 {t['threat_no']} 위험 등급 재정의 요청: {t['severity']} → {to_severity}")
    return after


def _lock_pending(conn, override_id):
    o = conn.execute("SELECT * FROM severity_override WHERE override_id = %s FOR UPDATE", (override_id,)).fetchone()
    if o is None:
        raise ApiError.not_found("재정의 요청")
    if o["status"] != "PENDING":
        raise ApiError(409, f"이미 처리된 요청입니다. (현재: {o['status']})")
    return o


def _process(conn, override_id, comment, approve):
    """승인 · 반려 (ADMIN, 요청자 본인 제외)."""
    require_admin(conn)
    comment = _limited(conn, comment, COMMENT_KEY, COMMENT_DEFAULT, "처리 의견", False)
    o = _lock_pending(conn, override_id)
    me = current_user(conn)["user_id"]
    if o["requested_by"] == me:
        raise ApiError(403, "본인이 요청한 재정의는 승인 · 반려할 수 없습니다.")
    t = conn.execute("SELECT * FROM threat_event WHERE threat_id = %s FOR UPDATE", (o["threat_id"],)).fetchone()
    if approve:
        if t["severity"] != o["from_severity"]:
            raise ApiError(409, f"요청 뒤 위험 등급이 바뀌었습니다. (요청 당시 {o['from_severity']}, 현재 {t['severity']})")
        alert_no = _apply(conn, t, o["to_severity"], comment)
    status = "APPROVED" if approve else "REJECTED"
    conn.execute(
        """
        UPDATE severity_override SET status = %s, processed_by = %s, processed_at = now(), process_comment = %s
         WHERE override_id = %s
        """, (status, me, comment, override_id))
    after = _get_override(conn, override_id)
    audit(conn, MENU, "APPROVE" if approve else "REJECT", "severity_override", override_id,
          {"status": "PENDING", "severity": t["severity"]},
          {"status": status, "comment": comment} | ({"severity": o["to_severity"], "alert_no": alert_no} if approve else {}),
          f"위협 {t['threat_no']} 위험 등급 재정의 {'승인' if approve else '반려'}: "
          f"{o['from_severity']} → {o['to_severity']}")
    return after


def _apply(conn, t, to, comment):
    """승인 반영: 위협 · 경보 등급 변경 (호출한 쪽 트랜잭션). 경보가 없고 새 등급이 alert_policy 에 맞으면 경보 생성.
    처리 완료 · 오탐 경보도 상태는 그대로 두고 등급만 바꾼다. 경보 등급 변경은 alert_history(SEVERITY) 에 남긴다."""
    tid, frm = t["threat_id"], t["severity"]
    conn.execute("UPDATE threat_event SET severity = %s WHERE threat_id = %s", (to, tid))
    a = conn.execute("SELECT alert_id, alert_no FROM alert WHERE threat_id = %s FOR UPDATE", (tid,)).fetchone()
    if a is not None:
        conn.execute("UPDATE alert SET severity = %s, updated_at = now() WHERE alert_id = %s", (to, a["alert_id"]))
        alert_id, alert_no = a["alert_id"], a["alert_no"]
    else:
        alert_id = alerts.create_from_threat(conn, tid, to, _title(conn, t))
        if alert_id is None:
            return None
        alert_no = conn.execute("SELECT alert_no FROM alert WHERE alert_id = %s", (alert_id,)).fetchone()["alert_no"]
    alerts._history(conn, alert_id, alerts.ACTION_SEVERITY, frm, to, comment)
    return alert_no


def _title(conn, t):
    """탐지 엔진과 같은 경보 제목 규칙 (services.detect._title: 계정 가림 포함)."""
    r = conn.execute("SELECT * FROM detection_rule WHERE rule_id = %s", (t["rule_id"],)).fetchone()
    logs = events.related_logs(conn, t["threat_id"], 1)
    observed = t["evidence"].get("observed") if isinstance(t["evidence"], dict) else None
    # 조건 기반 규칙은 관측값을 제목에 넣지 않는다 (탐지 엔진과 같게)
    return detect._title(r, t["group_key"], observed if r["detect_method"] == "THRESHOLD" else None,
                         logs[0] if logs else None, rules.read_conditions(r["condition_expr"]))


def approve(conn, override_id, comment):
    return _process(conn, override_id, comment, True)


def reject(conn, override_id, comment):
    return _process(conn, override_id, comment, False)


def cancel(conn, override_id):
    """요청자 본인이 대기 중 요청을 취소."""
    require_writable(conn)
    o = _lock_pending(conn, override_id)
    if o["requested_by"] != current_user(conn)["user_id"]:
        raise ApiError(403, "본인이 요청한 재정의만 취소할 수 있습니다.")
    conn.execute("UPDATE severity_override SET status = 'CANCELED', processed_at = now() WHERE override_id = %s",
                 (override_id,))
    after = _get_override(conn, override_id)
    audit(conn, MENU, "CANCEL", "severity_override", override_id, {"status": "PENDING"}, {"status": "CANCELED"},
          f"위협 {after['threat_no']} 위험 등급 재정의 요청 취소: {o['from_severity']} → {o['to_severity']}")
    return after

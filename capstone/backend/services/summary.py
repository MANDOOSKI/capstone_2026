"""위협 이벤트 3줄 요약 (영역 4 · No 95–96). 외부로 보내지 않는 결정적 템플릿.

1줄(누가 · 무엇을 · 언제) · 2줄(맥락)은 탐지 엔진이 위협을 만들 때(threats.create) 한 번 만들어 threat_event.flow_summary ·
summary_generated_at 에 저장하고, 요약이 없는 예전 위협은 상세를 처음 열 때 만든다. 한 번 만든 뒤에는 다시 만들지 않는다.
3줄(판정: 규칙 · 현재 등급 · 경보 번호)은 재정의 · 늦은 경보 생성으로 바뀌므로 읽을 때 지금 값으로 만든다 (보안점검 5).

VIEWER 용 1–2줄은 같은 때 evidence.summary_viewer 에 함께 저장한다. 계정 값은 1줄의 '누가' 에만 나오므로 그 부분만 바꾸고,
2줄이 계정 기준 맥락(출발지 IP 없음)이면 통째로 안내 문구로 바꾼다 (보안점검 6).
"""
import logging
from datetime import timedelta

from database.db import jsonb
from . import settings
from .common import KST, MASK_USER_EVENT_TYPES

log = logging.getLogger(__name__)

WINDOW_KEY, WINDOW_DEFAULT = "analysis.related_window_hours", 24
TYPES_KEY, TYPES_DEFAULT = "analysis.summary_context_types", 5
TIMEOUT_KEY, TIMEOUT_DEFAULT = "analysis.summary_timeout_ms", 500
SCAN_KEY, SCAN_DEFAULT = "analysis.summary_scan_max", 10000
VIEWER_ACCOUNT_CONTEXT = "맥락: 계정 기준 맥락은 분석가 이상만 볼 수 있습니다"

# 보안점검 3: 연결된 이벤트 중 하나라도 로그인 실패 계열이면 계정을 숨긴다. 코드는 상수(식별자 형식)라 SQL 에 그대로 넣는다
_MASK_IN = ", ".join(f"'{c}'" for c in sorted(MASK_USER_EVENT_TYPES))
HAS_MASK_TYPE_SQL = f"""
    EXISTS (SELECT 1 FROM threat_event_link ml
              JOIN normalized_event mne ON mne.event_id = ml.event_id AND mne.event_time = ml.event_time
             WHERE ml.threat_id = t.threat_id AND mne.event_type_code IN ({_MASK_IN})) AS has_mask_type"""


def account_masked(t):
    """VIEWER 에게 위협의 계정을 숨길지 (목록 · 상세 · 요약 공용, fail-closed).

    t: threat_event 행 + rule_event_type · group_by · has_mask_type(HAS_MASK_TYPE_SQL).
    규칙 유형이 없거나(여러 유형) 규칙 유형 · 연결 이벤트 유형 중 하나라도 로그인 실패 계열이거나 그룹 키를 숨기는 위협이면 숨김.
    """
    from .threats import _masked_group_key   # threats 가 이 모듈을 import 하므로 지연 import
    return (t["rule_event_type"] is None or t["rule_event_type"] in MASK_USER_EVENT_TYPES
            or t["has_mask_type"] is not False or _masked_group_key(t, False))


def window(conn, t):
    """연관 범위: 위협의 처음 ~ 마지막 이벤트 시각 ± analysis.related_window_hours."""
    h = timedelta(hours=settings.get_int(conn, WINDOW_KEY, WINDOW_DEFAULT))
    return t["first_event_time"] - h, t["last_event_time"] + h


def _kst(t):
    return t.astimezone(KST).strftime("%Y-%m-%d %H:%M:%S")


def _load(conn, threat_id):
    return conn.execute(
        f"""
        SELECT t.*, host(t.source_ip) AS ip, r.group_by, r.event_type_code AS rule_event_type, {HAS_MASK_TYPE_SQL}
          FROM threat_event t
          LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
         WHERE t.threat_id = %s
        """, (threat_id,)).fetchone()


def build(conn, threat_id):
    """(전체 1–2줄, VIEWER 용 1–2줄). 위협이 없으면 None."""
    t = _load(conn, threat_id)
    if t is None:
        return None
    # 연결 이벤트는 위협당 threats.MAX_LINKS 건까지라 집계 범위가 정해져 있다
    links = conn.execute(
        """
        SELECT ne.event_type_code, et.name, count(*) AS n,
               count(DISTINCT ne.user_account) AS users, count(DISTINCT ne.host_name) AS hosts
          FROM threat_event_link l
          JOIN normalized_event ne ON ne.event_id = l.event_id AND ne.event_time = l.event_time
          JOIN event_type et ON et.event_type_code = ne.event_type_code
         WHERE l.threat_id = %s
         GROUP BY ne.event_type_code, et.name ORDER BY n DESC
        """, (threat_id,)).fetchall()
    etype = t["rule_event_type"] or (links[0]["event_type_code"] if links else None)
    tname = next((x["name"] for x in links if x["event_type_code"] == etype), None) or etype or "이벤트"

    # 1줄: 누가 · 무엇을 · 언제
    spread = []
    if links and max(x["users"] for x in links) > 1:
        spread.append(f"계정 {max(x['users'] for x in links)}개")
    if links and max(x["hosts"] for x in links) > 1:
        spread.append(f"호스트 {max(x['hosts'] for x in links)}개")
    when = (f"{_kst(t['first_event_time'])} ~ {_kst(t['last_event_time'])} 동안 '{tname}' {t['event_count']}건"
            + (f" ({', '.join(spread)})" if spread else ""))
    hide = account_masked(t)

    def who(masked):
        account = None if t["user_account"] is None else ("계정(가림)" if masked else f"계정 {t['user_account']}")
        parts = [p for p in (t["ip"] and f"출발지 IP {t['ip']}", account) if p]
        if not parts and t["group_key"] is not None:
            parts = ["그룹(가림)" if masked else f"그룹 {t['group_key']}"]
        return " · ".join(parts) or "출처 미상"

    # 2줄: 같은 출발지 IP(없으면 같은 계정)의 다른 이벤트, 위협 전후 범위, 유형별 건수
    # 보안점검 1: 최근 analysis.summary_scan_max 건까지만 읽어 센다 (넘으면 '이상')
    start, end = window(conn, t)
    hours = settings.get_int(conn, WINDOW_KEY, WINDOW_DEFAULT)
    by_account = t["ip"] is None and t["user_account"] is not None
    if t["ip"] is None and not by_account:
        context = "맥락: 출발지 IP · 계정 정보가 없어 연관 이벤트를 찾지 않음"
    else:
        by, col, val = (("같은 계정", "ne.user_account = %s", t["user_account"]) if by_account
                        else ("같은 출발지 IP", "ne.source_ip = %s::inet", t["ip"]))
        scan = settings.get_int(conn, SCAN_KEY, SCAN_DEFAULT)
        rows = conn.execute(
            f"""
            SELECT et.name, count(*) AS n, sum(count(*)) OVER () AS scanned
              FROM (SELECT ne.event_type_code FROM normalized_event ne
                     WHERE ne.event_time >= %s AND ne.event_time <= %s AND {col}
                       AND NOT EXISTS (SELECT 1 FROM threat_event_link l
                                        WHERE l.threat_id = %s AND l.event_id = ne.event_id AND l.event_time = ne.event_time)
                     ORDER BY ne.event_time DESC LIMIT %s) x
              JOIN event_type et ON et.event_type_code = x.event_type_code
             GROUP BY et.name ORDER BY n DESC, et.name LIMIT %s
            """, (start, end, val, threat_id, scan, settings.get_int(conn, TYPES_KEY, TYPES_DEFAULT))).fetchall()
        capped = bool(rows) and rows[0]["scanned"] >= scan
        counts = ", ".join(f"{r['name']} {r['n']}건" for r in rows) or "없음"
        context = f"맥락: 전후 {hours}시간 {by}의 다른 이벤트 — {counts}" + (f" (최근 {scan}건 이상 중 집계)" if capped else "")

    full = [f"{who(False)}: {when}", context]
    return full, [f"{who(hide)}: {when}", VIEWER_ACCOUNT_CONTEXT if by_account else context]


def fill(conn, threat_id):
    """요약이 없을 때만 만들어 저장 (이미 있으면 그대로). 호출한 쪽 트랜잭션 안에서 실행한다."""
    made = build(conn, threat_id)
    if made is None:
        return
    full, viewer = made
    conn.execute(
        """
        UPDATE threat_event SET flow_summary = %s, summary_generated_at = now(),
               evidence = evidence || jsonb_build_object('summary_viewer', %s::jsonb)
         WHERE threat_id = %s AND flow_summary IS NULL
        """, ("\n".join(full), jsonb(viewer), threat_id))


def fill_safe(conn, threat_id):
    """보안점검 1: 세이브포인트 + 시간 상한(analysis.summary_timeout_ms) 안에서 fill. 실패하면 경고만 남기고
    flow_summary 는 NULL 로 둔다 (상세를 열 때 다시 시도). 탐지 배치 · 상세 조회가 요약 때문에 실패하지 않게."""
    if conn.execute("SELECT flow_summary IS NOT NULL AS done FROM threat_event WHERE threat_id = %s",
                    (threat_id,)).fetchone()["done"]:
        return
    ms = settings.get_int(conn, TIMEOUT_KEY, TIMEOUT_DEFAULT)
    saved = conn.execute("SELECT current_setting('statement_timeout') AS v").fetchone()["v"]
    try:
        with conn.transaction():
            conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(ms),))
            fill(conn, threat_id)
    except Exception as e:  # noqa: BLE001 — 요약 실패가 탐지 · 조회를 멈추면 안 된다
        log.warning("위협 #%s 3줄 요약 생성 실패(나중에 다시 시도): %s", threat_id, e)
    finally:
        # 세이브포인트를 RELEASE 하면 SET LOCAL 값이 트랜잭션 끝까지 남으므로 되돌린다
        conn.execute("SELECT set_config('statement_timeout', %s, true)", (saved,))


def verdict(t):
    """3줄: 지금 값으로 만든 판정. t: rule_id · rule_name · severity · alert_no 를 가진 행."""
    return (f"판정: 규칙 '{t['rule_name'] or t['rule_id']}' → 위험 등급 {t['severity']}, "
            + (f"경보 {t['alert_no']}" if t["alert_no"] else "경보 없음"))


def lines(t, show):
    """저장된 1–2줄 + 읽을 때 만든 3줄. 요약이 없거나 VIEWER 용이 없는 행(직접 넣은 요약 등)은 None (fail-closed).
    예전에 3줄로 저장된 행도 앞 2줄만 쓴다."""
    if t["flow_summary"] is None:
        return None
    if show:
        stored = t["flow_summary"].split("\n")[:2]
    else:
        viewer = t["evidence"].get("summary_viewer") if isinstance(t["evidence"], dict) else None
        if not isinstance(viewer, list):
            return None
        stored = viewer[:2]
    return [*stored, verdict(t)]

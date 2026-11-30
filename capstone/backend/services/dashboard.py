"""6. 통합 대시보드 (기능정의서 No 153–186).

시간별 집계(TB_23): 탐지기 프로세스가 끝난 시각을 stat_event_hourly · stat_raw_hourly 에 넣는다 (aggregate_pending).
시각별 상태는 stat_hour_state 한 행: aggregated_at 이 있는 시각만 조회가 집계를 쓰고, 나머지(현재 시각 · 아직 안 된 시각 ·
실패가 쌓인 시각 · 백필 한도 밖)는 원본에서 실시간으로 센다 → 시각 단위로 나뉘어 두 번 세거나 빠뜨리지 않는다.
회차당 작업량은 dashboard.stat_hours_per_tick · stat_tick_budget_ms 로 제한해 탐지를 오래 막지 않는다.
집계 뒤 늦게 들어온 과거 시각 이벤트는 created_at 워터마크(parse_cursor 'dashboard_dirty')로 찾아 그 시각을 다시 집계한다.

화면 설정(TB_22): 사용자별 위젯 표시 · 기본 기간.
"""
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from database.db import connect, jsonb
from . import settings
from .common import KST, SEVERITIES, ApiError, ConcurrencyLimit, can_see_raw, current_user, iso, now_utc, truncate

log = logging.getLogger(__name__)

DIRTY_CURSOR = "dashboard_dirty"   # parse_cursor: 늦은 이벤트를 찾은 created_at 워터마크 (epoch 초)
HOUR = timedelta(hours=1)
PERIODS = {"1h": "1H", "24h": "24H", "7d": "7D"}   # API 값 → user_preference.dashboard_period
WIDGET_KEYS = ("collect", "events", "trend", "severity_ratio", "attack_types", "top_ips", "recent_threats", "recent_alerts")
DEFAULT_PERIOD = "24h"
# 설정이 없거나 형식 오류일 때 쓰는 값 (11_dashboard.sql 시드와 같게)
DEFAULTS = {"dashboard.refresh_sec": 30, "dashboard.refresh_min_sec": 10, "dashboard.stat_backfill_hours": 9600,
            "dashboard.stat_lag_sec": 120, "dashboard.stat_timeout_ms": 5000, "dashboard.recent_limit": 10,
            "dashboard.top_limit": 5, "dashboard.stat_hours_per_tick": 2, "dashboard.stat_tick_budget_ms": 3000,
            "dashboard.stat_max_failures": 3, "dashboard.stat_retry_sec": 60, "dashboard.stat_dirty_margin_sec": 600,
            "dashboard.stat_lock_key": 5200618, "dashboard.rebuild_max_days": 31, "dashboard.cache_sec": 10,
            "dashboard.max_concurrent": 4}


def _setting(conn, key):
    return settings.get_int(conn, key, DEFAULTS[key])


def _floor_hour(t):
    return t.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


# ───────────── 시간별 집계 ─────────────

def _aggregate(conn, bucket):
    """한 시각(정각~1시간) 집계 + 상태 기록. 그 시각 행을 지우고 다시 넣는다 (여러 번 실행해도 같은 결과)."""
    end = bucket + HOUR
    conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(_setting(conn, "dashboard.stat_timeout_ms")),))
    conn.execute("DELETE FROM stat_event_hourly WHERE bucket_hour = %s", (bucket,))
    conn.execute(
        """
        INSERT INTO stat_event_hourly (bucket_hour, target_id, event_type_code, severity, event_count)
        SELECT %s, target_id, event_type_code, coalesce(severity, 'NONE'), count(*)
          FROM normalized_event WHERE event_time >= %s AND event_time < %s
         GROUP BY target_id, event_type_code, coalesce(severity, 'NONE')
        """, (bucket, bucket, end))
    conn.execute("DELETE FROM stat_raw_hourly WHERE bucket_hour = %s", (bucket,))
    conn.execute(
        """
        INSERT INTO stat_raw_hourly (bucket_hour, target_id, raw_log_count)
        SELECT %s, target_id, count(*) FROM raw_log WHERE received_at >= %s AND received_at < %s GROUP BY target_id
        """, (bucket, bucket, end))
    conn.execute(
        """
        INSERT INTO stat_hour_state (bucket_hour, aggregated_at) VALUES (%s, now())
        ON CONFLICT (bucket_hour) DO UPDATE
           SET aggregated_at = now(), fail_count = 0, last_error = NULL, next_try_at = NULL
        """, (bucket,))


def data_start(conn):
    """가장 오래된 원본(정규화 이벤트 event_time · 원본 로그 received_at)의 정시. 없으면 None.
    각 파티션 인덱스의 첫 값만 읽어 싸다. 이보다 앞 시각은 원본이 없어 집계 없이도 0 이다."""
    t = conn.execute("SELECT least((SELECT min(event_time) FROM normalized_event), "
                     "(SELECT min(received_at) FROM raw_log)) AS t").fetchone()["t"]
    return None if t is None else _floor_hour(t)


def purge_stats(conn, cutoff, dry_run=False):
    """로그 보관 기간 정리(영역 8, services.retention)가 부른다: cutoff 이전 시각의 집계 · 집계 상태 행 삭제.
    호출한 쪽 트랜잭션. 반환: 테이블별 행 수 (dry_run 이면 지울 행 수)."""
    out = {}
    for table in ("stat_event_hourly", "stat_raw_hourly", "stat_hour_state"):
        if dry_run:
            out[table] = conn.execute(f"SELECT count(*) AS n FROM {table} WHERE bucket_hour < %s", (cutoff,)).fetchone()["n"]
        else:
            out[table] = conn.execute(f"DELETE FROM {table} WHERE bucket_hour < %s", (cutoff,)).rowcount
    return out


def _lock(conn, wait=False):
    """집계기 · rebuild 공용 세션 advisory lock (dashboard.stat_lock_key). 시각마다 커밋하므로 트랜잭션 잠금이 아니다."""
    key = _setting(conn, "dashboard.stat_lock_key")
    if wait:
        conn.execute("SELECT pg_advisory_lock(%s)", (key,))
        return key
    return key if conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (key,)).fetchone()["ok"] else None


def _unlock(conn, key):
    conn.rollback()   # 실패한 트랜잭션 안에서는 해제 쿼리를 못 돌린다
    conn.execute("SELECT pg_advisory_unlock(%s)", (key,))
    conn.commit()


def _mark_dirty(conn, now):
    """늦게 들어온 이벤트(created_at 이 워터마크 - 여유 이후)가 이미 집계된 시각에 속하면 그 시각을 다시 집계 대상으로.

    같은 이벤트로 여러 번 되돌리지 않게 dirty_seen_at(그 시각을 되돌린 이벤트 중 가장 늦은 created_at)을 남긴다.
    여유(dashboard.stat_dirty_margin_sec)는 커밋이 늦은 이벤트 · 워터마크 겹침용.
    raw_log 는 집계 기준(received_at)이 곧 넣은 시각이라 늦은 행이 생기지 않아 보지 않는다 (stat_lag_sec 가 커밋 지연을 덮음).
    """
    row = conn.execute("SELECT last_id FROM parse_cursor WHERE name = %s", (DIRTY_CURSOR,)).fetchone()
    since = (datetime.fromtimestamp(row["last_id"], timezone.utc) if row else now) \
        - timedelta(seconds=_setting(conn, "dashboard.stat_dirty_margin_sec"))
    n = conn.execute(
        """
        UPDATE stat_hour_state s SET aggregated_at = NULL, fail_count = 0, next_try_at = NULL, dirty_seen_at = d.m
          FROM (SELECT date_trunc('hour', event_time) AS h, max(created_at) AS m FROM normalized_event
                 WHERE created_at >= %s GROUP BY 1) d
         WHERE s.bucket_hour = d.h AND s.aggregated_at IS NOT NULL
           AND d.m > s.aggregated_at - make_interval(secs => %s)
           AND d.m > coalesce(s.dirty_seen_at, '-infinity')
        """, (since, _setting(conn, "dashboard.stat_dirty_margin_sec"))).rowcount
    conn.execute("INSERT INTO parse_cursor (name, last_id) VALUES (%s, %s) ON CONFLICT (name) DO UPDATE "
                 "SET last_id = EXCLUDED.last_id, updated_at = now()", (DIRTY_CURSOR, int(now.timestamp())))
    return n


def aggregate_pending(conn, stop=None):
    """끝난 시각 중 집계가 없는 것을 최근순으로, 회차당 dashboard.stat_hours_per_tick 시각 · stat_tick_budget_ms 까지.

    처음 · 오래 밀렸으면 dashboard.stat_backfill_hours 시간 전까지만. 정각 + stat_lag_sec 이 지난 시각만.
    실패한 시각은 fail_count 를 올리고 stat_retry_sec × 2^(실패-1) 뒤 다시, stat_max_failures 번이면 더 시도하지 않는다
    (그 시각은 원본에서 실시간으로 세고, 다른 시각을 막지 않는다). 다른 프로세스가 잠금을 쥐고 있으면 건너뛴다.
    반환: 집계한 시각 수.
    """
    if conn.execute("SELECT to_regclass('stat_hour_state') IS NULL AS missing").fetchone()["missing"]:
        conn.rollback()
        return 0   # 11_dashboard.sql 적용 전: 경고 없이 건너뜀
    key = _lock(conn)
    if key is None:
        conn.rollback()
        return 0
    deadline = time.monotonic() + _setting(conn, "dashboard.stat_tick_budget_ms") / 1000
    done = 0
    try:
        now = now_utc()
        conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(_setting(conn, "dashboard.stat_timeout_ms")),))
        if _mark_dirty(conn, now):
            log.info("대시보드 집계: 늦게 들어온 이벤트가 있어 다시 집계할 시각이 생김")
        conn.commit()
        last_ready = _floor_hour(now - timedelta(seconds=_setting(conn, "dashboard.stat_lag_sec"))) - HOUR
        # Q5 a: 보관 기간 전체(기본 400일)를 집계하되 가장 오래된 원본보다 앞 시각은 만들지 않는다 (빈 상태 행 방지)
        oldest = _floor_hour(now) - HOUR * _setting(conn, "dashboard.stat_backfill_hours")
        first = data_start(conn)
        oldest = max(oldest, first) if first is not None else last_ready + HOUR   # 원본이 없으면 할 일 없음
        todo = [r["h"] for r in conn.execute(
            """
            SELECT h FROM generate_series(%s::timestamptz, %s::timestamptz, interval '1 hour') h
              LEFT JOIN stat_hour_state s ON s.bucket_hour = h
             WHERE s.bucket_hour IS NULL
                OR (s.aggregated_at IS NULL AND s.fail_count < %s AND (s.next_try_at IS NULL OR s.next_try_at <= now()))
             ORDER BY h DESC LIMIT %s
            """, (oldest, last_ready, _setting(conn, "dashboard.stat_max_failures"),
                  _setting(conn, "dashboard.stat_hours_per_tick"))).fetchall()]
        conn.commit()
        for bucket in todo:
            if (stop is not None and stop.is_set()) or time.monotonic() > deadline:
                break
            try:
                _aggregate(conn, bucket)
                conn.commit()
                done += 1
            except Exception as e:  # noqa: BLE001 — 이 시각만 실패로 남기고 다른 시각은 계속
                conn.rollback()
                fails = conn.execute(
                    """
                    INSERT INTO stat_hour_state (bucket_hour, fail_count, last_error, next_try_at)
                    VALUES (%s, 1, %s, now() + make_interval(secs => %s))
                    ON CONFLICT (bucket_hour) DO UPDATE
                       SET fail_count = stat_hour_state.fail_count + 1, last_error = EXCLUDED.last_error,
                           next_try_at = now() + make_interval(secs => %s * 2 ^ stat_hour_state.fail_count)
                    RETURNING fail_count
                    """, (bucket, truncate(str(e), 300), _setting(conn, "dashboard.stat_retry_sec"),
                          _setting(conn, "dashboard.stat_retry_sec"))).fetchone()["fail_count"]
                conn.commit()
                level = log.error if fails >= _setting(conn, "dashboard.stat_max_failures") else log.warning
                level("대시보드 집계 %s 실패 %d회%s: %s", iso(bucket), fails,
                      " — 더 시도하지 않고 원본에서 센다" if level is log.error else "", e)
    finally:
        _unlock(conn, key)
    return done


def aggregate_safe(config, stop=None):
    """탐지기 프로세스용: 자기 연결 · 트랜잭션 · 시간 상한으로 집계하고, 실패해도 예외를 내지 않는다 (탐지에 영향 없음)."""
    try:
        with connect(config) as conn:
            n = aggregate_pending(conn, stop)
        if n:
            log.info("대시보드 시간별 집계 %d시간 완료", n)
        return n
    except Exception as e:  # noqa: BLE001 — 집계 실패가 탐지를 멈추면 안 된다. 다음 회차에 다시
        log.warning("대시보드 시간별 집계 실패(다음 회차에 다시): %s", e)
        return None


def rebuild(conn, start, end):
    """[start, end) 범위의 시각을 다시 집계 (집계기와 같은 잠금을 기다린다). 최대 dashboard.rebuild_max_days 일.
    반환: 시각 수. 실패한 시각이 있으면 그 시각에서 멈추고 예외."""
    days = _setting(conn, "dashboard.rebuild_max_days")
    if end - start > timedelta(days=days):
        raise ValueError(f"다시 집계 범위는 최대 {days}일입니다.")
    key = _lock(conn, wait=True)
    try:
        bucket, n = _floor_hour(start), 0
        while bucket < end:
            _aggregate(conn, bucket)
            conn.commit()
            bucket += HOUR
            n += 1
        return n
    finally:
        _unlock(conn, key)


# ───────────── 대시보드 조회 ─────────────

def _window(period, now):
    """(시작, 끝, 추이 단위). 1h = 5분 12칸, 24h = 시간 24칸, 7d = 시간 168칸 (현재 시각 칸 포함)."""
    if period == "1h":
        five = now.replace(minute=now.minute - now.minute % 5, second=0, microsecond=0)
        return five - timedelta(minutes=55), now, timedelta(minutes=5)
    hours = 24 if period == "24h" else 24 * 7
    return _floor_hour(now) - HOUR * (hours - 1), now, HOUR


def _kst_iso(t):
    return t.astimezone(KST).isoformat()


def _split(conn, start, end, unit):
    """(집계를 쓸 시각 목록, 원본에서 셀 구간 목록). 구간은 집계 없는 연속 시각을 합친 [a, b).
    5분 단위(1h)는 전부 원본."""
    if unit != HOUR:
        return [], [(start, end)]
    done = {r["bucket_hour"] for r in conn.execute(
        "SELECT bucket_hour FROM stat_hour_state WHERE bucket_hour >= %s AND bucket_hour < %s AND aggregated_at IS NOT NULL",
        (start, _floor_hour(end)))}
    ranges, t = [], start
    while t < end:
        if t in done:
            t += HOUR
            continue
        a = t
        while t < end and t not in done:
            t += HOUR
        ranges.append((a, min(t, end)))
    return sorted(done), ranges


def _live_union(select, column, ranges, group, pre_args=()):
    """원본 실시간 조회: 구간마다 단일 범위 조건(파티션 프루닝 · 인덱스 범위 검색)으로 나눠 UNION ALL."""
    parts = [f"{select} WHERE {column} >= %s AND {column} < %s GROUP BY {group}" for _ in ranges]
    args = [x for a, b in ranges for x in (*pre_args, a, b)]
    return " UNION ALL ".join(parts), args


# ───────────── 범위 집계 (대시보드 · 보고서 공용, [start, end)) ─────────────

def split(conn, start, end, unit=HOUR):
    """(집계를 쓸 시각 목록, 원본에서 셀 구간 목록). 보고서도 이 결과를 아래 함수들에 넘긴다."""
    return _split(conn, start, end, unit)


def target_counts(conn, split, hidden, limit=None):
    """수집 건수 (대상별, 수집 화면처럼 삭제 · 내부 대상 제외). split = split(...) 결과."""
    hours, ranges = split
    live_raw, raw_args = _live_union("SELECT target_id, count(*) AS n FROM raw_log", "received_at", ranges, "target_id")
    return conn.execute(
        f"""
        SELECT t.target_id, t.name, coalesce(sum(x.n), 0)::bigint AS count
          FROM collect_target t
          LEFT JOIN (SELECT target_id, sum(raw_log_count) AS n FROM stat_raw_hourly
                      WHERE bucket_hour = ANY(%s) GROUP BY target_id
                     {"UNION ALL " + live_raw if ranges else ""}) x ON x.target_id = t.target_id
         WHERE t.deleted_at IS NULL AND t.name <> %s
         GROUP BY t.target_id, t.name ORDER BY count DESC, t.target_id LIMIT %s
        """, [hours, *raw_args, hidden, limit]).fetchall()


def event_counts(conn, start, unit, split):
    """이벤트: (등급 · 유형 · 시각칸) 별 건수를 집계 + 실시간으로 모아 (등급별, 시각칸별, 유형별) dict 로.
    등급 NONE(미부여)은 전체(시각칸 · 유형)에만 들어간다. 5분 단위는 start 기준 칸."""
    hours, ranges = split
    trunc, pre = ("date_bin('5 minutes', event_time, %s::timestamptz)", (start,)) if unit != HOUR         else ("date_trunc('hour', event_time)", ())
    live_ev, ev_args = _live_union(
        f"SELECT coalesce(severity, 'NONE') AS severity, event_type_code, {trunc} AS bucket, count(*) AS n "
        "FROM normalized_event", "event_time", ranges, "1, 2, 3", pre)
    rows = conn.execute(
        f"""
        SELECT severity, event_type_code, bucket, sum(n)::bigint AS n FROM (
            SELECT severity, event_type_code, bucket_hour AS bucket, event_count AS n FROM stat_event_hourly
             WHERE bucket_hour = ANY(%s)
            {"UNION ALL " + live_ev if ranges else ""}) x
         GROUP BY 1, 2, 3
        """, [hours, *ev_args]).fetchall()
    by_sev = {s: 0 for s in SEVERITIES}
    by_bucket, by_type = {}, {}
    for r in rows:
        if r["severity"] in by_sev:
            by_sev[r["severity"]] += r["n"]
        by_bucket[r["bucket"]] = by_bucket.get(r["bucket"], 0) + r["n"]
        by_type[r["event_type_code"]] = by_type.get(r["event_type_code"], 0) + r["n"]
    return by_sev, by_bucket, by_type


def attack_counts(conn, by_type, top):
    """공격 유형: event_type.attack_type 매핑 (NULL 은 '공격 통계 제외' — 04 주석의 정의)."""
    types = {r["event_type_code"]: r["attack_type"] for r in
             conn.execute("SELECT event_type_code, attack_type FROM event_type WHERE attack_type IS NOT NULL")}
    attacks = {}
    for code, n in by_type.items():
        if code in types:
            attacks[types[code]] = attacks.get(types[code], 0) + n
    return [{"attack_type": a, "name": a, "count": n}
            for a, n in sorted(attacks.items(), key=lambda x: (-x[1], x[0]))[:top]]


def top_source_ips(conn, start, end, top):
    """위협 이벤트의 출발지 IP 상위 (탐지 시각 기준)."""
    return conn.execute(
        """
        SELECT host(source_ip) AS source_ip, count(*) AS count FROM threat_event
         WHERE detected_at >= %s AND detected_at < %s AND source_ip IS NOT NULL
         GROUP BY source_ip ORDER BY count(*) DESC, threat_event.source_ip LIMIT %s   -- inet 순 (별칭은 문자열)
        """, (start, end, top)).fetchall()


def threat_severity_counts(conn, start, end):
    """위협 이벤트 등급별 건수 (탐지 시각 기준). 대시보드에는 없고 보고서가 쓴다."""
    out = {s: 0 for s in SEVERITIES}
    for r in conn.execute("SELECT severity, count(*) AS n FROM threat_event WHERE detected_at >= %s AND detected_at < %s "
                          "GROUP BY severity", (start, end)):
        out[r["severity"]] = r["n"]
    return out


def daily(points):
    """시간 칸 → KST 날짜별 합 (7d 화면 · 주간 · 월간 보고서)."""
    days = {}
    for p in points:
        d = p["t"][:10]
        days[d] = days.get(d, 0) + p["count"]
    return [{"t": f"{d}T00:00:00+09:00", "count": n} for d, n in days.items()]


def hourly_points(start, end, unit, by_bucket, inclusive=True):
    """start 부터 unit 칸마다 건수 (빈 칸은 0). inclusive: end 가 칸 시작이면 그 칸도 (대시보드 현재 칸)."""
    points, t = [], start
    while t < end or (inclusive and t == end):
        points.append({"t": _kst_iso(t), "count": by_bucket.get(t, 0)})
        t += unit
    return points


# 결과 캐시 (기간 · 계정 가림 여부별, dashboard.cache_sec 초). 프로세스 안 공유
_cache, _cache_lock = {}, threading.Lock()
# 동시 계산 수 (dashboard.max_concurrent). 상한은 설정에서 매번 읽는다
_running = ConcurrencyLimit("대시보드 요청이 많습니다. 잠시 후 다시 시도하세요.")


def get(conn, period):
    """캐시 → 동시 계산 상한 → 계산. 상한을 넘으면 429."""
    if period not in PERIODS:
        raise ApiError.bad_request("기간은 1h, 24h, 7d 중 하나입니다.")
    show = can_see_raw(conn)
    key = (period, show)
    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None and hit[0] > time.monotonic():
            return hit[1]
    with _running.slot(_setting(conn, "dashboard.max_concurrent")):
        result = _compute(conn, period, show)
    with _cache_lock:
        _cache[key] = (time.monotonic() + _setting(conn, "dashboard.cache_sec"), result)
    return result


def clear_cache():
    with _cache_lock:
        _cache.clear()


def _compute(conn, period, show):
    now = now_utc()
    start, end, unit = _window(period, now)
    from routes.collect_target import self_target_name   # 내부 대상(SIEM 자체 기록) 이름
    hidden = self_target_name(conn)
    top, recent = _setting(conn, "dashboard.top_limit"), _setting(conn, "dashboard.recent_limit")

    split = _split(conn, start, end, unit)
    by_target = target_counts(conn, split, hidden)
    by_sev, by_bucket, by_type = event_counts(conn, start, unit, split)
    points = hourly_points(start, end, unit, by_bucket)
    trend_daily = daily(points) if period == "7d" else None

    attack_types = attack_counts(conn, by_type, top)
    top_ips = top_source_ips(conn, start, end, top)

    threats = conn.execute(
        """
        SELECT t.threat_id, t.threat_no, t.detected_at, t.severity, t.user_account, host(t.source_ip) AS ip,
               r.name AS rule_name
          FROM threat_event t LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
         WHERE t.detected_at >= %s AND t.detected_at < %s
         ORDER BY t.detected_at DESC, t.threat_id DESC LIMIT %s
        """, (start, end, recent)).fetchall()
    recent_threats = []
    for x in threats:
        # VIEWER 에게는 대시보드 어디에도 계정 값을 주지 않는다 (영역 4 공용 판정 summary.account_masked 보다 엄격:
        # 성공 로그인 계정도 숨김). IP 는 보인다
        masked = not show and x["user_account"] is not None
        recent_threats.append({
            "threat_id": x["threat_id"], "threat_no": x["threat_no"], "detected_at": iso(x["detected_at"]),
            "rule_name": x["rule_name"], "severity": x["severity"], "source_ip": x["ip"],
            "user_account": None if masked else x["user_account"],
            "user_masked": masked,
        })

    alerts = conn.execute(
        """
        SELECT a.alert_id, a.alert_no, a.created_at, a.severity, a.title, a.status, r.name AS rule_name
          FROM alert a
          LEFT JOIN threat_event t ON t.threat_id = a.threat_id
          LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
         WHERE a.created_at >= %s AND a.created_at < %s ORDER BY a.created_at DESC, a.alert_id DESC LIMIT %s
        """, (start, end, recent)).fetchall()
    # 예전 경보 제목에는 계정이 들어 있을 수 있다 → VIEWER 에게는 제목 대신 규칙 이름 (title_masked)
    recent_alerts = [r | {"created_at": iso(r["created_at"]), "title": r["title"] if show else None,
                          "title_masked": not show} for r in alerts]
    new_count = conn.execute("SELECT count(*) AS n FROM alert WHERE status = 'NEW'").fetchone()["n"]

    return {
        "period": period, "from": iso(start), "to": iso(end), "generated_at": iso(now),
        "refresh_sec": refresh_sec(conn),
        "collect": {"total": sum(r["count"] for r in by_target), "by_target": by_target},
        "events": {"total": sum(by_bucket.values()), "by_severity": by_sev},
        "trend": {"unit": "5m" if unit != HOUR else "1h", "points": points},
        "trend_daily": trend_daily,
        "attack_types": attack_types,
        "top_ips": top_ips,
        "recent_threats": recent_threats,
        "recent_alerts": recent_alerts,
        "alerts": {"new_count": new_count},
    }


def refresh_sec(conn):
    return max(_setting(conn, "dashboard.refresh_sec"), _setting(conn, "dashboard.refresh_min_sec"))


# ───────────── 화면 설정 (TB_22) ─────────────

def _user_id(conn):
    user = current_user(conn)
    if user is None:
        raise ApiError(401, "로그인이 필요합니다.")
    return user["user_id"]


def preferences(conn):
    row = conn.execute("SELECT dashboard_period, dashboard_widgets FROM user_preference WHERE user_id = %s",
                       (_user_id(conn),)).fetchone()
    stored = row["dashboard_widgets"] if row and isinstance(row["dashboard_widgets"], dict) else {}
    period = next((k for k, v in PERIODS.items() if row and v == row["dashboard_period"]), DEFAULT_PERIOD)
    return {"widgets": {k: stored.get(k, True) is not False for k in WIDGET_KEYS},
            "period": period, "widget_keys": list(WIDGET_KEYS)}


def save_preferences(conn, data):
    """부분 수정: widgets 는 준 키만 덮어쓰고, period 는 주면 바꾼다. 허용 목록 밖 키 · 값은 400."""
    if not isinstance(data, dict) or set(data) - {"widgets", "period"}:
        raise ApiError.bad_request("widgets · period 만 바꿀 수 있습니다.")
    widgets = data.get("widgets", {})
    if not isinstance(widgets, dict):
        raise ApiError.bad_request("widgets 형식은 {키: true/false} 입니다.")
    unknown = sorted(set(widgets) - set(WIDGET_KEYS))
    if unknown:
        raise ApiError.bad_request(f"알 수 없는 위젯입니다: {', '.join(unknown)}")
    if any(not isinstance(v, bool) for v in widgets.values()):
        raise ApiError.bad_request("위젯 표시 값은 true/false 입니다.")
    period = data.get("period")
    if period is not None and (not isinstance(period, str) or period not in PERIODS):
        raise ApiError.bad_request("기간은 1h, 24h, 7d 중 하나입니다.")
    conn.execute(
        """
        INSERT INTO user_preference (user_id, dashboard_period, dashboard_widgets)
        VALUES (%s, coalesce(%s, %s), %s)
        ON CONFLICT (user_id) DO UPDATE
           SET dashboard_period = coalesce(%s, user_preference.dashboard_period),
               dashboard_widgets = user_preference.dashboard_widgets || EXCLUDED.dashboard_widgets,
               updated_at = now()
        """, (_user_id(conn), PERIODS.get(period), PERIODS[DEFAULT_PERIOD], jsonb(widgets), PERIODS.get(period)))
    return preferences(conn)


"""로그 보관 기간 정리 (영역 8 · No 222–224).

log.purge_time(KST HH:MM) 이 지나면 탐지기 프로세스가 별도 스레드에서 실행한다 (start_due → run_due). 탐지와 다른 연결 ·
잠금 · 시간 상한이고 실패해도 예외를 내지 않는다.
- raw_log · normalized_event · parse_result 의 월 파티션 중 범위 전체가 cutoff(now − log.retention_days) 이전인 것을 DROP,
  DEFAULT 파티션은 cutoff 이전 행을 배치로 DELETE (DB 함수, 13_settings.sql). 보안점검: 대상 하나 = 트랜잭션 하나이고
  호출마다 lock_timeout(log.purge_lock_timeout_ms) — 부모 테이블 잠금이 길게 남아 수집 · 파싱 · 탐지를 막지 않게.
  잠금을 못 얻은 대상은 건너뛰고, 다 끝나야 그날 완료로 표시한다 (log.purge_retry_min 뒤 다시, 하루 log.purge_max_attempts 번).
- 대시보드 시간별 집계는 cutoff 가 속한 달의 시작 이전 행을 지운다 (services.dashboard.purge_stats).
- threat_event · alert · severity_override · admin_audit_log · login_history 는 건드리지 않는다.
  threat_event_link 는 normalized_event 를 FK 로 참조하지 않아 DROP 을 막지 않고, 탐지 근거로 남긴다
  (상세 화면은 사라진 이벤트 수를 purged_log_count · '보관 기간 경과로 삭제됨' 으로 보여 준다).
"""
import logging
import threading
import time as clock
from datetime import time, timedelta, timezone

from psycopg import errors

from database.db import connect
from . import dashboard, settings, sysconfig
from .common import KST, audit, iso, now_utc

log = logging.getLogger(__name__)

MENU = "시스템 설정"
DONE = "log_purge"          # parse_cursor: 마지막으로 '다 끝낸' 날 (KST yyyymmdd)
TRY = "log_purge_try"       # parse_cursor: 오늘 시도 횟수 (yyyymmdd * 100 + 횟수), updated_at = 마지막 시도
MIN_RETENTION_DAYS = 7
DEFAULTS = {"log.retention_days": 90, "log.purge_lock_key": 5200719, "log.purge_timeout_ms": 300000,
            "log.purge_lock_timeout_ms": 5000, "log.purge_batch_rows": 10000, "log.purge_retry_min": 10,
            "log.purge_max_attempts": 6}
SKIPPABLE = (errors.LockNotAvailable, errors.QueryCanceled)


def _setting(conn, key):
    return settings.get_int(conn, key, DEFAULTS[key])


CUTOFF_MARGIN = timedelta(minutes=1)


def _days(conn):
    """보관 일수: 캐시가 아니라 DB 의 지금 값 (DB 함수 purge_check_cutoff 와 같은 값 · 같은 최소 7일)."""
    v = conn.execute("SELECT setting_value AS v FROM system_setting WHERE setting_key = 'log.retention_days'").fetchone()
    days = v["v"] if v is not None and isinstance(v["v"], int) and not isinstance(v["v"], bool) else DEFAULTS["log.retention_days"]
    return max(days, MIN_RETENTION_DAYS)


def cutoff(conn, now=None):
    """정리 기준 시각. now 를 주면(시험) now − 보관 일수. 아니면 DB 의 now() 로 계산하고 1분 더 과거로 —
    파이썬 시계로 계산하면 트랜잭션 시작 시각(DB now())보다 늦어 DB 검사(now() − N일 이전만)에 걸린다."""
    days = _days(conn)
    if now is not None:
        return now - timedelta(days=days)
    return conn.execute("SELECT now() - make_interval(days => %s) - %s AS c", (days, CUTOFF_MARGIN)).fetchone()["c"]


def _limits(conn):
    """이 트랜잭션의 잠금 대기 · 쿼리 시간 상한."""
    conn.execute("SELECT set_config('lock_timeout', %s, true), set_config('statement_timeout', %s, true)",
                 (str(_setting(conn, "log.purge_lock_timeout_ms")), str(_setting(conn, "log.purge_timeout_ms"))))


def run(conn, dry_run=False, now=None):
    """정리 1회. 반환: {cutoff, dry_run, complete, partitions, skipped_partitions, default_rows, stat_rows}.
    다른 프로세스가 잠금을 쥐고 있으면 {"skipped": True}. dry_run 이면 대상만 센다 (감사 없음)."""
    key = _setting(conn, "log.purge_lock_key")
    if not conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (key,)).fetchone()["ok"]:
        conn.rollback()
        return {"skipped": True}
    try:
        # Q6 a: 예약 시각이 지난 보관 기간 단축을 먼저 적용 (그 전까지는 지금 값으로 정리)
        if conn.execute("SELECT to_regclass('setting_pending_change') IS NOT NULL AS ok").fetchone()["ok"]:
            if sysconfig.apply_due_changes(conn):
                log.info("예약된 설정 단축을 적용함")
            conn.commit()
        cut = cutoff(conn, now)
        stat_cut = cut.astimezone(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        _limits(conn)
        plan = conn.execute("SELECT * FROM purge_targets(%s)", (cut,)).fetchall()
        conn.commit()
        result = {"cutoff": iso(cut), "stat_cutoff": iso(stat_cut), "dry_run": dry_run, "skipped": False,
                  "partitions": [], "skipped_partitions": [], "default_rows": {}, "stat_rows": {}}
        parts = [r for r in plan if r["upper_bound"] is not None]
        defaults = [r for r in plan if r["upper_bound"] is None]
        if dry_run:
            result["partitions"] = [{"parent": r["parent"], "partition": r["partition_name"],
                                     "upper_bound": iso(r["upper_bound"]), "rows": r["row_count"]} for r in parts]
            result["default_rows"] = {r["parent"]: r["row_count"] for r in defaults}
            result["stat_rows"] = dashboard.purge_stats(conn, stat_cut, dry_run=True)
            result["complete"] = True
            conn.rollback()
            return result
        for r in parts:   # 파티션 하나 = 트랜잭션 하나
            try:
                _limits(conn)
                n = conn.execute("SELECT purge_drop_partition(%s, %s) AS n", (r["partition_name"], cut)).fetchone()["n"]
                conn.commit()
                result["partitions"].append({"parent": r["parent"], "partition": r["partition_name"],
                                             "upper_bound": iso(r["upper_bound"]), "rows": n})
            except SKIPPABLE as e:
                conn.rollback()
                result["skipped_partitions"].append({"partition": r["partition_name"], "reason": type(e).__name__})
        batch = _setting(conn, "log.purge_batch_rows")
        for r in defaults:   # 배치 하나 = 트랜잭션 하나
            total = 0
            try:
                while True:
                    _limits(conn)
                    n = conn.execute("SELECT purge_default_batch(%s, %s, %s) AS n", (r["parent"], cut, batch)).fetchone()["n"]
                    conn.commit()
                    total += n
                    if n < batch:
                        break
            except SKIPPABLE as e:
                conn.rollback()
                result["skipped_partitions"].append({"partition": r["partition_name"], "reason": type(e).__name__})
            result["default_rows"][r["parent"]] = total
        try:
            _limits(conn)
            result["stat_rows"] = dashboard.purge_stats(conn, stat_cut)
            conn.commit()
        except SKIPPABLE as e:
            conn.rollback()
            result["skipped_partitions"].append({"partition": "stat_*", "reason": type(e).__name__})
        result["complete"] = not result["skipped_partitions"]
        # 작업자 = 시스템 (요청 밖이면 user_id NULL)
        audit(conn, MENU, "PURGE", "log_retention", None, None, result,
              f"로그 보관 기간 정리: 파티션 {len(result['partitions'])}개 삭제"
              + ("" if result["complete"] else f", {len(result['skipped_partitions'])}개 다음에 다시")
              + f" (기준 {cut.astimezone(KST):%Y-%m-%d %H:%M})", selflog=False)
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (key,))
        conn.commit()


def _today(now):
    return int(now.astimezone(KST).strftime("%Y%m%d"))


def _due(conn, now):
    """오늘(KST) log.purge_time 이 지났고, 오늘 아직 다 끝내지 못했고, 시도 간격 · 횟수 안이면 True."""
    try:
        h, m = (int(x) for x in str(settings.get(conn, "log.purge_time")).split(":"))
        at = time(h, m)
    except (KeyError, ValueError):
        at = time(3, 0)
    if now.astimezone(KST).time() < at:
        return False
    day = _today(now)
    done = conn.execute("SELECT last_id FROM parse_cursor WHERE name = %s", (DONE,)).fetchone()
    if done is not None and done["last_id"] >= day:
        return False
    tried = conn.execute("SELECT last_id, updated_at FROM parse_cursor WHERE name = %s", (TRY,)).fetchone()
    if tried is not None and tried["last_id"] // 100 == day:
        if tried["last_id"] % 100 >= _setting(conn, "log.purge_max_attempts"):
            return False
        if now - tried["updated_at"] < timedelta(minutes=_setting(conn, "log.purge_retry_min")):
            return False
    return True


def _mark(conn, name, value):
    conn.execute("INSERT INTO parse_cursor (name, last_id, updated_at) VALUES (%s, %s, now()) ON CONFLICT (name) DO UPDATE "
                 "SET last_id = EXCLUDED.last_id, updated_at = now()", (name, value))


def run_due(config, now=None):
    """탐지기 프로세스용: 때가 되면 정리. 시도 횟수를 먼저 남기고, 다 끝나면 그날 완료 표시. 예외를 내지 않는다."""
    now = now or now_utc()
    try:
        with connect(config) as conn:
            if conn.execute("SELECT to_regproc('purge_targets') IS NULL AS missing").fetchone()["missing"]:
                return None   # 13_settings.sql 적용 전
            if conn.execute("SELECT to_regclass('setting_pending_change') IS NOT NULL AS ok").fetchone()["ok"]:
                sysconfig.apply_due_changes(conn)   # 정리 시각이 아니어도 예약 시각이 되면 적용 (1분마다 확인)
                conn.commit()
            if not _due(conn, now):
                return None
            day = _today(now)
            tried = conn.execute("SELECT last_id FROM parse_cursor WHERE name = %s", (TRY,)).fetchone()
            count = tried["last_id"] % 100 if tried is not None and tried["last_id"] // 100 == day else 0
            _mark(conn, TRY, day * 100 + count + 1)
            conn.commit()
            result = run(conn, now=now)
            if result.get("complete"):
                _mark(conn, DONE, day)
                conn.commit()
        if not result.get("skipped"):
            log.info("로그 보관 기간 정리: 파티션 %d개 삭제, 건너뜀 %d, 집계 행 %s", len(result["partitions"]),
                     len(result["skipped_partitions"]), result["stat_rows"])
        return result
    except Exception as e:  # noqa: BLE001 — 정리 실패가 탐지를 멈추면 안 된다. 시도 횟수 안에서 다시
        log.error("로그 보관 기간 정리 실패: %s", type(e).__name__)
        return None


_thread = None
_checked_at = 0.0
CHECK_EVERY_SEC = 60


def start_due(config):
    """탐지기 tick 에서 부른다: 1분에 한 번만 확인하고, 정리는 별도 스레드에서 (오래 걸려도 탐지 회차를 막지 않게)."""
    global _thread, _checked_at
    if (_thread is not None and _thread.is_alive()) or clock.monotonic() - _checked_at < CHECK_EVERY_SEC:
        return
    _checked_at = clock.monotonic()
    _thread = threading.Thread(target=run_due, args=(config,), name="log-purge", daemon=True)
    _thread.start()

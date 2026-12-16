"""탐지 엔진 (WBS 5.2 · No 130–136).

1회 실행 = 마지막으로 처리한 정규화 이벤트 ID 이후의 이벤트를 batch_size 만큼 읽어
활성 규칙과 비교 → 조건 기반 / 반복 행위 탐지 → 위협 이벤트 · 경보 생성.

영역5 보강 D5/L2: 처리 위치(cursor)는 DB(parse_cursor 의 'detector' 행)에 두고, 위협 · 경보 생성과 같은 트랜잭션에서
옮긴다. 행이 없을 때(처음)만 detect.startup_lookback_min 분 전부터 시작하고, 그 뒤에는 꺼져 있던 기간과 무관하게 이어서
처리한다. 이미 탐지된 이벤트는 건너뛰어 중복을 막는다.
영역5 보강 D3: 주기 실행은 별도 프로세스(python -m detector)가 한다. 웹은 탐지하지 않는다 (dev 수동 실행은 run_once).
"""
import ipaddress
import logging
import threading
from datetime import timedelta

from database.db import connect
from . import events, rules, settings, threats
from .common import REGEX_ERRORS, admin_regex, timed  # Q19 a: 정규식 실행 시간 제한
from .common import KST, MASK_USER_EVENT_TYPES, now_utc, truncate  # 영역5 보강: 제목 계정 가림 대상 (B 정의)

log = logging.getLogger(__name__)

SERVICE_CODE = "DETECTOR"
VERSION = "0.1.0"
IP_FIELDS = {"source_ip", "dest_ip"}
CURSOR_NAME = "detector"  # 영역5 보강 D5: parse_cursor 행 이름
# 보안점검(설정 형식 오류): system_setting 값이 없거나 정수가 아닐 때 쓰는 값 (09_detect.sql 시드와 같게)
DEFAULTS = {"detect.advisory_lock_key": 5200517, "detect.startup_lookback_min": 60, "detect.cursor_lag_sec": 10,
            "detect.match_max_chars": 1024, "detect.regex_max_len": 256, "detect.max_threats_per_rule_run": 50,
            "detect.window_scan_max": 10000, "detect.regex_timeout_ms": 100, "detect.regex_timeout_max_per_run": 3}


def _setting(conn, key):
    return settings.get_int(conn, key, DEFAULTS[key])


# ───────────── 이벤트 값 꺼내기 ─────────────

class EventView:
    """정규화 이벤트에서 규칙 조건의 field 값을 꺼낸다."""

    __slots__ = ("event",)

    def __init__(self, event):
        self.event = event

    def value(self, field):
        """field(normalized_event 컬럼명 또는 extra.<키>)에 해당하는 값(문자열). 없으면 None."""
        e = self.event
        if field in ("event_type_code", "log_type_code", "source_ip", "dest_ip", "user_account", "host_name"):
            return e[field]
        if field == "message":
            return e.get("message")   # 원문을 읽은 배치에만 있다 (find_after · find_in_window with_message)
        if field == "target_id":
            return str(e["target_id"])
        if field == "dest_port":
            return None if e["dest_port"] is None else str(e["dest_port"])
        if field and field.startswith("extra."):
            extra = e["extra"] if isinstance(e["extra"], dict) else {}  # 형식 오류는 해당 필드 불일치로 처리
            return rules.as_text(extra.get(field[len("extra."):]))
        return None

    def hour_kst(self):
        """발생 시각의 KST 시(0–23). 운영 시간 판단용."""
        return self.event["event_time"].astimezone(KST).hour


# ───────────── 규칙 컴파일 ─────────────

def _range(text):
    m = rules.RANGE.fullmatch(text or "")
    if not m:
        raise ValueError(f"범위 형식 오류: {text}")
    return int(m.group(1)), int(m.group(2))


def _to_int(s):
    try:
        return None if s is None else int(s.strip())
    except ValueError:
        return None


def _ip_matches(ip, cidr_or_ip):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr_or_ip, strict=False)
    except ValueError:
        return False  # IP 리터럴이 아니면(호스트명 등) 불일치


def _compile_condition(c, max_chars, regex_max, timeout=None, on_timeout=lambda: None):
    # 영역5 보강 H1: max_chars(detect.match_max_chars) — contains · regex 는 대상 문자열 앞부분만 검사
    # 보안점검: regex_max(detect.regex_max_len) — 등록 뒤 설정이 줄었거나 DB 에 직접 넣은 규칙도 실행 시 다시 확인
    field, op = c["field"], c["op"]
    expected = rules.as_text(c.get("value"))

    if op == "eq":
        return lambda v: expected is not None and v.value(field) == expected
    if op == "ne":
        return lambda v: expected is not None and v.value(field) != expected
    if op == "contains":
        def contains(v):
            s = v.value(field)
            return s is not None and expected is not None and expected in s[:max_chars]  # 영역5 보강 H1: 길이 상한
        return contains
    if op == "regex":
        # 영역5 보강 H1: 위험 정규식(중첩 반복 등)은 저장된 규칙이라도 실행하지 않고 규칙을 건너뛴다.
        # 판정은 등록 검증과 같은 함수(services.rules.dangerous_regex)를 써서 '등록은 되는데 실행은 건너뜀'이 없게 한다
        # 보안점검(fail-open): 문자열이 아니거나 빈 정규식은 모든 값에 일치하므로 규칙을 건너뛴다
        raw = c.get("value")
        if not isinstance(raw, str) or not raw:
            raise ValueError(f"정규식 값이 문자열이 아니거나 비어 있음: {truncate(repr(raw), 80)}")
        if len(raw) > regex_max:
            raise ValueError(f"정규식이 {regex_max}자를 넘음: {truncate(raw, 80)}")
        if rules.dangerous_regex(raw):
            raise ValueError(f"위험한 정규식(중첩 반복 · 반복 안 분기): {truncate(raw, 80)}")
        pattern = admin_regex(raw)

        def regex(v):
            s = v.value(field)
            if s is None:
                return False
            try:  # Q19 a: timeout(detect.regex_timeout_ms) 을 넘으면 불일치로 보고 엔진에 알린다
                return timed(pattern.search, s[:max_chars], timeout) is not None  # 영역5 보강 H1: 길이 상한
            except TimeoutError:
                on_timeout()
                return False
        return regex
    if op == "in":
        values = c.get("value")
        allowed = {rules.as_text(x) for x in values} if isinstance(values, list) else set()
        return lambda v: v.value(field) in allowed
    if op in ("between", "not_between"):
        lo, hi = _range(expected)
        inside = op == "between"

        def between(v):
            n = _to_int(v.value(field))
            return n is not None and inside == (lo <= n < hi)
        return between
    if op in ("hour_between", "hour_not_between"):
        # 반열림 구간 [lo, hi): "9-18" → 09:00 ~ 17:59 (KST)
        lo, hi = _range(expected)
        inside = op == "hour_between"
        return lambda v: inside == (lo <= v.hour_kst() < hi)
    raise ValueError(f"지원하지 않는 연산자: {op}")


def _compile_exception(field, values):
    """예외 조건: 필드 값이 목록 중 하나와 같으면(IP 필드는 CIDR 포함) 탐지 제외."""
    ip = field in IP_FIELDS

    def test(v):
        s = v.value(field)
        if s is None:
            return False
        return any(_ip_matches(s, c) if ip else c == s for c in values)
    return test


class CompiledRule:
    """탐지 1회 실행 동안 쓰도록 조건 · 정규식을 미리 컴파일한 규칙."""

    def __init__(self, rule, max_chars, regex_max, timeout=None, on_timeout=lambda r: None):
        # 영역5 보강 H1: max_chars = detect.match_max_chars. Q19 a: timeout(초) · on_timeout(rule) = 정규식 시간 초과 시
        self.rule = rule
        self.conditions = rules.read_conditions(rule["condition_expr"])
        self.condition_tests = [_compile_condition(c, max_chars, regex_max, timeout, lambda: on_timeout(rule))
                                for c in self.conditions]
        self.exception_tests = [_compile_exception(k, v or []) for k, v in (rule["exceptions"] or {}).items()]
        self.uses_message = any(c["field"] == "message" for c in self.conditions)

    def matches(self, v):
        """이벤트 유형 · 로그 유형 · 조건이 모두 일치하고, 예외 조건에 하나도 걸리지 않으면 True."""
        r, e = self.rule, v.event
        if r["event_type_code"] is not None and r["event_type_code"] != e["event_type_code"]:
            return False
        if r["log_type_code"] is not None and r["log_type_code"] != e["log_type_code"]:
            return False
        return all(t(v) for t in self.condition_tests) and not any(t(v) for t in self.exception_tests)

    def group_key(self, v):
        """그룹 키 (threat_event.group_key, 명세서 예: 203.0.113.47 / deploy@db-01).

        SOURCE_IP → 출발지 IP, USER_ACCOUNT → 계정@호스트, TARGET → 호스트명.
        그룹 기준이 없는 조건 기반 규칙은 호스트명 → 출발지 IP 순으로 사용.
        """
        group = self.rule["group_by"]
        host = v.value("host_name")
        if group is None:
            return host if host is not None else v.value("source_ip")
        if group == "SOURCE_IP":
            return v.value("source_ip")
        if group == "USER_ACCOUNT":
            user = v.value("user_account")
            return None if user is None else (user if host is None else f"{user}@{host}")
        if group == "TARGET":
            return host if host is not None else f"target-{v.value('target_id')}"
        return None


# ───────────── 엔진 ─────────────

class DetectionEngine:

    def __init__(self, config, batch_size=1000, stop=None):
        # 영역5 보강 D5: startup_lookback_min 인자 → 설정 detect.startup_lookback_min, 메모리 cursor → DB
        # 영역5 보강 D3: stop(threading.Event) 이 켜지면 배치 사이에서 멈춘다 (탐지기 프로세스 정상 종료)
        self.config = config
        self.batch_size = batch_size
        self.stop = stop
        self._lock = threading.Lock()

    def run_all(self):
        """쌓인 이벤트가 많으면 batch 가 빌 때까지 반복. 실행할 때마다 DETECTOR heartbeat 갱신.

        잠금: 같은 프로세스 안은 self._lock. 영역5 보강 M3: 여러 프로세스(탐지기 2개 · dev 수동 실행)는 배치 트랜잭션마다
        pg_try_advisory_xact_lock(detect.advisory_lock_key) 를 걸고, 잠그지 못하면 이번 회차를 건너뛴다 (skipped=True).
        """
        with self._lock:
            self._made = {}  # 보안점검(경보 폭주): 이번 실행(run_all)에서 규칙별로 만든 위협 수
            self._timeouts = {}  # Q19 a: 이번 실행에서 규칙별 정규식 시간 초과 횟수
            processed = created = 0
            last = None
            skipped = False
            while True:
                with connect(self.config) as conn:  # 정상 종료 시 COMMIT, 예외 시 ROLLBACK
                    if not self._try_lock(conn):  # 영역5 보강 M3: 다른 프로세스가 실행 중
                        skipped = True
                        break
                    n, c, batch_last = self._run_once(conn)
                # 영역5 보강 D5: 처리 위치는 _run_once 가 같은 트랜잭션에서 DB 에 옮겼다 (실패하면 함께 롤백)
                if batch_last is not None:
                    last = batch_last
                processed += n
                created += c
                if n < self.batch_size or (self.stop is not None and self.stop.is_set()):
                    break

            if skipped and processed == 0:  # 영역5 보강 M3: 실행한 프로세스가 heartbeat 를 남긴다
                return {"processed": 0, "created": 0, "last_event_id": None, "skipped": True}
            if created:
                log.info("탐지 완료: 이벤트 %d건 처리, 위협 이벤트 %d건 생성", processed, created)
            heartbeat(self.config, "UP", f"최근 실행: 이벤트 {processed}건 처리, 위협 이벤트 {created}건 생성")
            return {"processed": processed, "created": created, "last_event_id": last, "skipped": skipped}

    @staticmethod
    def _try_lock(conn):
        """영역5 보강 M3: 트랜잭션 단위 advisory lock (커밋 · 롤백 시 자동 해제)."""
        key = _setting(conn, "detect.advisory_lock_key")
        return conn.execute("SELECT pg_try_advisory_xact_lock(%s) AS ok", (key,)).fetchone()["ok"]

    def _run_once(self, conn):
        # 영역5 보강 D5/L2: 처리 위치를 DB 에서 읽는다 (FOR UPDATE). 행이 없으면 처음 시작 → lookback 분 전부터
        row = conn.execute("SELECT last_id FROM parse_cursor WHERE name = %s FOR UPDATE", (CURSOR_NAME,)).fetchone()
        if row is None:
            since = now_utc() - timedelta(minutes=_setting(conn, "detect.startup_lookback_min"))
            cursor = events.cursor_since(conn, since)
            conn.execute("INSERT INTO parse_cursor (name, last_id) VALUES (%s, %s) ON CONFLICT (name) DO NOTHING",
                         (CURSOR_NAME, cursor))
        else:
            cursor = row["last_id"]
        # 영역5 보강 M3: 커밋이 늦은 낮은 번호 이벤트를 건너뛰지 않도록 만든 지 detect.cursor_lag_sec 초 지난 것만
        rules_now = self._active_rules(conn, _setting(conn, "detect.match_max_chars"), _setting(conn, "detect.regex_max_len"))
        # 원문(message) 조건이 있는 규칙이 있을 때만 raw_log 를 함께 읽는다
        batch = events.find_after(conn, cursor, self.batch_size, _setting(conn, "detect.cursor_lag_sec"),
                                  with_message=any(r.uses_message for r in rules_now))
        if not batch:
            return 0, 0, None

        views = [EventView(e) for e in batch]
        created = 0
        self._cap = _setting(conn, "detect.max_threats_per_rule_run")  # 보안점검(경보 폭주)
        self._scan_max = _setting(conn, "detect.window_scan_max")       # 보안점검(창 전체 읽기)
        self._timeout_max = _setting(conn, "detect.regex_timeout_max_per_run")  # Q19 a
        for rule in rules_now:
            hits = []
            for v in views:
                if self._too_slow(rule.rule):
                    break
                if rule.matches(v):
                    hits.append(v)
            if not hits or self._too_slow(rule.rule):  # Q19 a: 시간 초과가 잦은 규칙은 이번 실행 동안 건너뜀
                continue
            if rule.rule["detect_method"] == "THRESHOLD":
                created += self._detect_threshold(conn, rule, hits)
            else:
                created += self._detect_condition(conn, rule, hits)
        # 영역5 보강 D5: 위협 · 경보와 같은 트랜잭션에서 처리 위치를 옮긴다
        conn.execute("UPDATE parse_cursor SET last_id = %s, updated_at = now() WHERE name = %s",
                     (batch[-1]["event_id"], CURSOR_NAME))
        return len(batch), created, batch[-1]["event_id"]

    def _detect_condition(self, conn, rule, hits):
        """조건 기반 탐지: 일치한 이벤트마다 위협 1건 (중복 억제 시간 안의 같은 그룹 키는 기존 위협에 붙임)."""
        r = rule.rule
        last_in_batch = {}
        created = 0
        for v in hits:
            e = v.event
            if threats.already_linked(conn, r["rule_id"], e["event_id"]):
                continue
            key = rule.group_key(v)
            prev = self._suppressed(conn, r, key, e["event_time"], last_in_batch)
            if prev is not None:  # 억제 시간 안: 버리지 않고 기존 위협에 붙인다 (경보는 만들지 않음)
                threats.attach(conn, prev, [e], r["severity"])
                continue
            if self._over_cap(r):
                break
            evidence = {"observed": _observed(rule, v)} | _evidence_base(rule)
            tid = threats.create(conn, r, key, [e], _title(r, key, None, e, rule.conditions), evidence)  # 영역5 보강: 제목 계정 가림
            last_in_batch[key] = (min(e["event_time"], now_utc()), tid)  # 보안점검 H2: 미래 시각으로 배치 내 억제를 늘리지 않음
            created += 1
        return created

    def _detect_threshold(self, conn, rule, hits):
        """반복 행위 탐지: 그룹 키별로 시간 창 안의 일치 이벤트 수를 세어 임계 횟수 이상이면 위협 1건."""
        r = rule.rule
        by_key = {}
        for v in hits:
            key = rule.group_key(v)
            # 영역5 보강 L3(유지): 그룹 키가 없는 이벤트(출발지 IP 없는 로그 등)는 누구의 반복인지 알 수 없어 제외.
            # 하나로 묶으면 서로 다른 출처가 합산돼 오탐이 되고, 키 없는 위협은 억제 · 중복 판단도 할 수 없다.
            if key is not None:
                by_key.setdefault(key, []).append(v)

        last_in_batch = {}
        created = 0
        for key, group in by_key.items():
            if self._too_slow(r):  # Q19 a
                break
            latest = max(v.event["event_time"] for v in group)
            # 이 시점까지 이미 탐지돼 있으면 건너뜀 (재처리 중복 방지)
            if threats.detected_since(conn, r["rule_id"], key, latest):
                continue

            start = latest - timedelta(seconds=r["time_window_sec"])
            # 영역5 보강 M1: 그룹 키 조건을 SQL 에 넣어 그 그룹의 이벤트만 읽는다
            args = (conn, start, latest, r["event_type_code"], r["log_type_code"], r["group_by"], group[0].event)
            more = ""
            if not rule.condition_tests and not rule.exception_tests:
                # 보안점검(창 전체 읽기): 조건 · 예외가 없으면 SQL 조건(유형 · 그룹 키)만으로 판정이 같다 → SQL 로 세고
                # 근거는 최근 MAX_LINKS 건만 읽는다
                stat = events.count_in_window(*args)
                count, first = stat["n"], stat["first"]
                in_window = events.find_in_window(*args, limit=threats.MAX_LINKS) if count > r["threshold_count"] else []
            else:
                # 조건 · 예외는 Python 판정 → 최근 detect.window_scan_max 건까지만 읽어 센다 (넘으면 '이상')
                rows = events.find_in_window(*args, limit=self._scan_max, with_message=rule.uses_message)
                in_window = [e for e in rows if rule.matches(EventView(e)) and rule.group_key(EventView(e)) == key]
                count, first = len(in_window), (in_window[-1]["event_time"] if in_window else None)
                more = " 이상" if len(rows) >= self._scan_max else ""
            if count <= r["threshold_count"] or self._too_slow(r):  # 임계값 판정: 초과(>) — 기능정의서 No 134 · WBS 5.2.2.1
                continue
            prev = self._suppressed(conn, r, key, latest, last_in_batch)
            if prev is not None:  # 억제 시간 안: 창 이벤트 중 앞 위협 이후 것만 붙인다
                threats.attach(conn, prev, in_window, r["severity"], newer_only=True)
                continue
            if self._over_cap(r):
                break

            in_window = in_window[:threats.MAX_LINKS][::-1]  # 오래된 순
            observed = f"{count}회{more} / {rules.window_text(r['time_window_sec'])}"
            evidence = {"observed": observed} | _evidence_base(rule)
            tid = threats.create(conn, r, key, in_window, _title(r, key, observed, in_window[-1], rule.conditions),  # 영역5 보강: 제목 계정 가림
                                 evidence, event_count=count, first_event_time=first)
            last_in_batch[key] = (min(latest, now_utc()), tid)  # 보안점검 H2: 미래 시각으로 배치 내 억제를 늘리지 않음
            created += 1
        return created

    def _regex_timed_out(self, r):
        """Q19 a: 정규식 시간 초과 1회 (불일치로 처리됨). detect.regex_timeout_max_per_run 을 넘으면 이번 실행 동안 건너뜀."""
        n = self._timeouts[r["rule_id"]] = self._timeouts.get(r["rule_id"], 0) + 1
        log.warning("탐지 규칙 #%s 정규식 실행 시간 초과(이번 실행 %d번째) — 불일치로 처리", r["rule_id"], n)
        if n == self._timeout_max + 1:
            log.warning("탐지 규칙 #%s '%s' 정규식 시간 초과가 %d번을 넘어 이번 실행 동안 건너뜀",
                        r["rule_id"], r["name"], self._timeout_max)

    def _too_slow(self, r):
        return self._timeouts.get(r["rule_id"], 0) > self._timeout_max

    def _over_cap(self, r):
        """보안점검(경보 폭주): 이번 실행에서 이 규칙이 detect.max_threats_per_rule_run 건을 만들었으면 True.
        넘친 이벤트는 위협을 만들지 않고 처리 위치만 지나간다 (밀린 이벤트가 끝없이 쌓이지 않게)."""
        n = self._made.get(r["rule_id"], 0)
        if n < self._cap:
            self._made[r["rule_id"]] = n + 1
            return False
        if n == self._cap:
            log.warning("탐지 규칙 #%s '%s' 이번 실행 위협 생성 상한(%d건) 도달 — 나머지는 만들지 않음",
                        r["rule_id"], r["name"], self._cap)
            self._made[r["rule_id"]] = n + 1
        return True

    @staticmethod
    def _suppressed(conn, r, key, at, last_in_batch):
        """suppress_sec(명세서 기본 0) 안에 같은 규칙 · 같은 그룹 키로 탐지된 위협이 있으면 그 위협 ID (새로 만들지 않고
        이벤트를 붙일 대상), 없으면 None. last_in_batch: 그룹 키 → (이번 실행에서 만든 위협의 기준 시각, 위협 ID)."""
        sec = r["suppress_sec"]
        if sec <= 0:
            return None
        since = at - timedelta(seconds=sec)
        prev = last_in_batch.get(key)
        if prev is not None and prev[0] >= since:
            return prev[1]
        return threats.suppressing(conn, r["rule_id"], key, since)

    def _active_rules(self, conn, max_chars, regex_max):  # 영역5 보강 H1: max_chars 전달
        compiled = []
        timeout = _setting(conn, "detect.regex_timeout_ms") / 1000
        for r in rules.active_rules(conn):
            try:
                compiled.append(CompiledRule(r, max_chars, regex_max, timeout, self._regex_timed_out))
            except (ValueError, *REGEX_ERRORS, TypeError, AttributeError, KeyError) as e:
                # 잘못 저장된 규칙 하나 때문에 전체 탐지가 멈추지 않도록 건너뛴다
                log.error("탐지 규칙 #%s '%s' 조건 오류로 건너뜀: %s", r["rule_id"], r["name"], e)
        return compiled


def _title(r, key, observed, sample=None, conditions=()):
    """alert.title (탐지 내용)

    영역5 보강: 제목은 경보 목록에서 VIEWER 에게도 보인다. 그룹 기준이 USER_ACCOUNT 이거나 로그인 실패 계열 이벤트면
    계정 값(아이디 칸에 잘못 친 비밀번호일 수 있음)을 넣지 않고 '계정 기준 (호스트 · IP)' 로 쓴다.
    실제 값은 threat_event.group_key · 근거(evidence)에 그대로 남고, 화면이 권한에 따라 가린다.
    sample: 제목을 만들 근거 이벤트 1건, conditions: 규칙 조건 목록 (관측값에 user_account 가 들어가는지).
    """
    s = sample or {}
    etype = r["event_type_code"] or s.get("event_type_code")
    if r["group_by"] == "USER_ACCOUNT" or etype in MASK_USER_EVENT_TYPES:
        if r["group_by"] == "USER_ACCOUNT":  # 그룹 키 = 계정@호스트 → 호스트나 IP 만
            if s.get("host_name"):
                key = f"계정 기준 (호스트 {s['host_name']})"
            elif s.get("source_ip"):
                key = f"계정 기준 (IP {s['source_ip']})"
            else:
                key = "계정 기준"
        if any(c.get("field") == "user_account" for c in conditions):
            observed = None  # 조건 관측값에 계정 값이 들어간다
    t = r["name"] + ("" if key is None else f" — {key}")
    return t if observed is None else f"{t} ({observed})"


def _evidence_base(rule):
    """근거(evidence) 공통: 조건 요약 + 보안점검(VIEWER 가림) 탐지 당시 기준의 가림 정보.

    mask_group_key: 그룹 키를 VIEWER 에게 숨길지 (나중에 규칙이 바뀌어도 탐지 당시 판단 유지)
    cond_viewer: 계정 · 허용 목록 밖 extra 조건 값을 *** 로 바꾼 조건 요약 (VIEWER 용)
    """
    r = rule.rule
    hidden = [c | {"value": "***"} if threats.sensitive_field(c.get("field")) else c for c in rule.conditions]
    return {"cond": rules.describe(r, rule.conditions), "cond_viewer": rules.describe(r, hidden),
            "mask_group_key": threats.mask_group_key(r["group_by"], r["event_type_code"])}


def _observed(rule, v):
    """조건 기반 탐지의 관측값: 조건 필드의 실제 값. 예: "extra.COMMAND=/bin/bash" """
    if not rule.conditions:
        return v.event["event_type_code"]
    def text(c):
        if c["field"] == "event_time":
            return f"시각={v.hour_kst()}시"
        value = v.value(c["field"])
        if c["field"] == "message" and value is not None:
            value = truncate(value, 200)   # 근거에는 앞부분만. 전체는 관련 로그 원문에서 본다
        return f"{c['field']}={'-' if value is None else value}"
    return ", ".join(text(c) for c in rule.conditions)


def heartbeat(config, status, message):
    """service_status 의 DETECTOR 갱신 (명세서 TB_26, No 229–233)."""
    try:
        with connect(config) as conn:
            conn.execute(
                """
                INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
                VALUES (%s, '탐지 엔진', %s, %s, %s, now())
                ON CONFLICT (service_code) DO UPDATE
                   SET status = EXCLUDED.status, version = EXCLUDED.version,
                       message = EXCLUDED.message, last_heartbeat_at = EXCLUDED.last_heartbeat_at
                """, (SERVICE_CODE, status, VERSION, truncate(message, 300)))
    except Exception as e:  # noqa: BLE001 — 상태 기록 실패가 탐지를 멈추면 안 된다
        log.warning("service_status 갱신 실패: %s", e)


# ───────────── 실행 진입점 ─────────────
# 영역5 보강 D3: 웹 안의 주기 실행 스레드(DetectionScheduler) · init_app 을 없앴다. 주기 실행은 python -m detector.


def run_once(config):
    """영역5 보강 D3: dev 수동 실행(/api/dev/detect)용 1회 실행. 탐지기 프로세스와 같은 DB 커서 · advisory lock 을 쓴다.

    config: Flask app.config 또는 config.Config 값 dict (DB_* · DETECTION_BATCH_SIZE).
    반환: {"processed", "created", "last_event_id", "skipped"} — 탐지기가 실행 중이면 skipped=True 로 바로 돌아온다.
    """
    return DetectionEngine(config, config["DETECTION_BATCH_SIZE"]).run_all()

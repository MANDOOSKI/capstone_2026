"""원본 로그 저장 · 중복 제거 · Syslog 수집 이력(collect_job) · 수집기 통계.

수신 스레드는 Store.add() 로 버퍼에 넣기만 하고, 저장 스레드(Store.run)가
COLLECT_FLUSH_SEC 초 또는 COLLECT_BATCH_SIZE 건 중 먼저 차는 쪽에서 한 번에 INSERT 한다.
"""
import logging
import threading
from collections import OrderedDict
from datetime import timedelta

import psycopg

from database.db import connect
from services import settings
from services.common import config_value, iso, now_utc

from .framing import dedup_hash, window_bounds

log = logging.getLogger(__name__)

SYSLOG = 'SYSLOG'
TLS_CAUSE = 'TLS 미지원'
STORE_CAUSE = '저장 오류'


def setting(conn, key):
    return int(settings.get(conn, key))


def insert_rows(conn, target_id, job_id, log_type_code, rows, dedup_min):
    """rows: [(received_at, sender_ip, text)] → (저장 건수, 중복 건수).

    같은 target_id 에서 같은 해시가 dedup_min 분 안에 이미 있거나, 같은 rows 안에 먼저 나온 경우 중복.
    dedup_min=None 이면 중복 검사 없이 전부 저장 (Syslog: 같은 초의 실제 반복 사건을 합치지 않기 위해. 해시는 그대로 저장)
    """
    if not rows:
        return 0, 0
    hashes = [dedup_hash(text) for _, _, text in rows]
    seen = set()
    if dedup_min is not None:
        since = min(r[0] for r in rows) - timedelta(minutes=dedup_min)
        seen = {r['dedup_hash'] for r in conn.execute(
            'SELECT DISTINCT dedup_hash FROM raw_log WHERE target_id = %s AND dedup_hash = ANY(%s) AND received_at >= %s',
            (target_id, list(set(hashes)), since))}
    new = []
    for (received_at, sender_ip, text), h in zip(rows, hashes):
        if dedup_min is not None:
            if h in seen:
                continue
            seen.add(h)
        new.append((received_at, target_id, job_id, log_type_code, sender_ip, text, h))
    if new:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO raw_log (received_at, target_id, job_id, log_type_code, sender_ip, raw_message, dedup_hash)
                VALUES (%s, %s, %s, %s, %s::inet, %s, %s)
                """, new)
    return len(new), len(rows) - len(new)


def insert_chunked(conn, target_id, job_id, log_type_code, rows, dedup_min):
    """COLLECT_BATCH_SIZE 단위로 나눠 insert_rows (중복 조회 파라미터 크기 제한)."""
    size = config_value('COLLECT_BATCH_SIZE')
    stored = dup = 0
    for i in range(0, len(rows), size):
        s, d = insert_rows(conn, target_id, job_id, log_type_code, rows[i:i + size], dedup_min)
        stored += s
        dup += d
    return stored, dup


class Window:
    """대상 하나의 현재 Syslog 수집 구간. job_id 는 첫 저장이 커밋된 뒤 채워진다."""
    __slots__ = ('start', 'end', 'job_id', 'error')

    def __init__(self, start, end, job_id=None):
        self.start, self.end, self.job_id, self.error = start, end, job_id, False


class Stats:
    """heartbeat 메시지용 누적 통계 · 미등록 송신지 집계 (프로세스 메모리)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.received = self.stored = self.duplicate = self.errors = 0
        self.buffer_dropped = 0  # 버퍼 상한(건수 · 바이트) 초과로 버린 메시지 누적
        self.unknown = OrderedDict()  # ip → [건수, 마지막 수신 시각]. 오래된(최근 수신이 먼 것) 것부터 제거

    def add(self, **kw):
        with self.lock:
            for k, v in kw.items():
                setattr(self, k, getattr(self, k) + v)

    def drop_unknown(self, ip, at):
        with self.lock:
            entry = self.unknown.pop(ip, None) or [0, None]
            entry[0] += 1
            entry[1] = at
            self.unknown[ip] = entry
            while len(self.unknown) > config_value('COLLECT_UNKNOWN_MAX'):
                self.unknown.popitem(last=False)

    def snapshot(self):
        """(통계 dict, 최근 오류 수). 오류 수는 직전 snapshot 이후 건수이며 호출 시 0 으로 되돌린다."""
        with self.lock:
            top = sorted(self.unknown.items(), key=lambda kv: kv[1][0], reverse=True)[:20]
            errors, self.errors = self.errors, 0
            return {
                'received_total': self.received,
                'stored_total': self.stored,
                'duplicate_total': self.duplicate,
                'dropped_unknown': [{'ip': ip, 'count': c, 'last_seen': iso(t)} for ip, (c, t) in top],
                'errors_recent': errors,
                'buffer_dropped': self.buffer_dropped,
            }, errors


class Store:

    def __init__(self, config, stats, stop):
        self.config = config
        self.stats = stats
        self.stop = stop
        self.cond = threading.Condition()
        self.buf = []          # (received_at, target, sender_ip, text, 바이트 수)
        self.buf_bytes = 0     # buf 원문 바이트 합계 (COLLECT_BUFFER_MAX_BYTES 상한)
        self.windows = {}      # target_id → Window (현재 구간)
        self.ended = []        # [(target_id, Window)] 새 구간으로 넘어가 닫기만 남은 구간
        self.tls_done = {}     # target_id → TLS 미지원 FAIL 을 남긴 구간 시작
        self.targets = {}      # ip → target dict (활성 SYSLOG 대상)
        self.targets_loaded = None
        self.targets_ready = threading.Event()

    # ───── 수신 스레드에서 호출 ─────

    def add(self, sender_ip, text):
        """미등록 IP 는 버리고 집계. TLS 대상은 수신하지 않는다(구간마다 FAIL 기록)."""
        target = self.targets.get(sender_ip)
        if target is None or target['syslog_protocol'] == 'TLS':
            if target is None:
                self.stats.drop_unknown(sender_ip, now_utc())
            return
        size = len(text.encode('utf-8'))
        with self.cond:
            if len(self.buf) >= config_value('COLLECT_BUFFER_MAX') or                     self.buf_bytes + size > config_value('COLLECT_BUFFER_MAX_BYTES'):
                self.stats.add(errors=1, buffer_dropped=1)  # DB 장애가 길어져 버퍼가 가득 참 → 새 로그 버림
                return
            # received_at 을 잠금 안에서 찍어야 flush 의 cutoff 이전 로그가 모두 버퍼에 들어 있음이 보장된다
            self.buf.append((now_utc(), target, sender_ip, text, size))
            self.buf_bytes += size
            if len(self.buf) >= config_value('COLLECT_BATCH_SIZE'):
                self.cond.notify()

    # ───── 저장 스레드 ─────

    def run(self):
        try:
            with connect(self.config) as conn:
                conn.autocommit = True
                self.recover(conn)
        except Exception:  # noqa: BLE001
            log.exception('이전 실행의 수집 작업 정리 실패')
        while not self.stop.is_set():
            with self.cond:
                self.cond.wait_for(lambda: len(self.buf) >= config_value('COLLECT_BATCH_SIZE') or self.stop.is_set(),
                                   timeout=config_value('COLLECT_FLUSH_SEC'))
            self.tick()

    def tick(self):
        """버퍼 저장 → 끝난 구간 닫기 → TLS 대상 오류 기록 → 대상 목록 갱신. 종료 시 한 번 더 호출된다."""
        with self.cond:
            cutoff = now_utc()
            batch, self.buf, self.buf_bytes = self.buf, [], 0
        try:
            with connect(self.config) as conn:
                conn.autocommit = True  # 대상 · 구간마다 conn.transaction() 으로 따로 커밋
                window_min = setting(conn, 'collect.syslog_job_window_min')
                self.flush(conn, batch, window_min)
                batch = []
                self.close_windows(conn, cutoff)
                self.record_tls(conn, cutoff, window_min)
                self.refresh_targets(conn)
        except psycopg.OperationalError as e:  # DB 연결 실패: 버퍼에 되돌려 다음 주기에 다시 저장
            log.warning('DB 연결 실패, 다음 주기에 다시 저장: %s', e)
            self.stats.add(errors=1)
            with self.cond:
                self.buf[:0] = batch
                self.buf_bytes += sum(r[4] for r in batch)
                over = 0  # 상한을 넘으면 오래된 것부터 버림
                while self.buf and (len(self.buf) - over > config_value('COLLECT_BUFFER_MAX') or
                                    self.buf_bytes > config_value('COLLECT_BUFFER_MAX_BYTES')):
                    self.buf_bytes -= self.buf[over][4]
                    over += 1
                if over:
                    del self.buf[:over]
                    self.stats.add(errors=over, buffer_dropped=over)
        except Exception:  # noqa: BLE001 — 남은 batch 는 버려진다: 건수를 오류로 집계하고 해당 구간을 PARTIAL 로
            log.exception('저장 주기 처리 실패 (%d건 버림)', len(batch))
            self.stats.add(errors=max(len(batch), 1))
            for rec in batch:
                w = self.windows.get(rec[1]['target_id'])
                if w is not None:
                    w.error = True

    def flush(self, conn, batch, window_min):
        by_target = {}
        for rec in batch:
            by_target.setdefault(rec[1]['target_id'], []).append(rec)
        for target_id, recs in by_target.items():
            for w, part in self._split_windows(target_id, recs, window_min):
                self._store_part(conn, w, part)

    def _split_windows(self, target_id, recs, window_min):
        """수신 시각 순 레코드를 구간별로 나눈다. window_min 변경은 현재 구간이 끝난 다음 구간부터 적용."""
        parts = []
        cur = []
        w = self.windows.get(target_id)
        for rec in recs:
            if w is None or rec[0] >= w.end:
                if cur:
                    parts.append((w, cur))
                    cur = []
                start, end = window_bounds(rec[0], window_min)
                if w is not None:
                    start = max(start, w.end)
                if w is not None:
                    self.ended.append((target_id, w))
                w = Window(start, end)
                self.windows[target_id] = w
            cur.append(rec)
        if cur:
            parts.append((w, cur))
        return [(w, p) for w, p in parts if p]

    def _store_part(self, conn, w, part):
        target = part[0][1]
        rows = [(at, ip, text) for at, _, ip, text, _ in part]
        try:
            with conn.transaction():
                job_id = w.job_id
                if job_id is None:
                    job_id = conn.execute(
                        """
                        INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, status)
                        VALUES (%s, %s, 'AUTO', %s, 'RUNNING') RETURNING job_id
                        """, (target['target_id'], SYSLOG, w.start)).fetchone()['job_id']
                stored, dup = insert_rows(conn, target['target_id'], job_id, target['log_type_code'], rows, None)  # Syslog: 중복 제거 안 함
                conn.execute(
                    """
                    UPDATE collect_job SET collected_count = collected_count + %s, duplicate_count = duplicate_count + %s
                     WHERE job_id = %s
                    """, (stored, dup, job_id))
                conn.execute('UPDATE collect_target SET last_collected_at = %s WHERE target_id = %s',
                             (part[-1][0], target['target_id']))
            w.job_id = job_id
            self.stats.add(stored=stored, duplicate=dup)
        except psycopg.OperationalError:
            raise
        except Exception:  # noqa: BLE001 — 데이터 오류 등: 이 묶음은 버리고 구간을 PARTIAL 로 표시
            log.exception('대상 #%s 원본 로그 %d건 저장 실패', target['target_id'], len(rows))
            w.error = True
            self.stats.add(errors=len(rows))

    def close_windows(self, conn, cutoff):
        """cutoff 전에 끝난 구간을 닫는다: 오류 없음 SUCCESS, 저장 오류 PARTIAL. 저장된 로그가 없던 구간은 작업 없음."""
        due = self.ended + [(t, w) for t, w in self.windows.items() if w.end <= cutoff]
        for target_id, w in due:
            with conn.transaction():
                if w.job_id is not None:
                    conn.execute(
                        "UPDATE collect_job SET status = %s, finished_at = %s WHERE job_id = %s AND status = 'RUNNING'",
                        ('PARTIAL' if w.error else 'SUCCESS', w.end, w.job_id))
                elif w.error:  # 구간 내내 저장에 실패
                    self._insert_fail(conn, target_id, w.start, w.end, STORE_CAUSE, '원본 로그 저장에 모두 실패했습니다.')
            if (target_id, w) in self.ended:
                self.ended.remove((target_id, w))
            if self.windows.get(target_id) is w:
                del self.windows[target_id]

    def record_tls(self, conn, now, window_min):
        """TLS 대상: 구간마다 FAIL 1건 (재시작해도 같은 구간에 다시 남기지 않음)."""
        for target in list(self.targets.values()):
            if target['syslog_protocol'] != 'TLS':
                continue
            start, _ = window_bounds(now, window_min)
            if self.tls_done.get(target['target_id']) == start:
                continue
            with conn.transaction():
                exists = conn.execute(
                    """
                    SELECT 1 FROM collect_job WHERE target_id = %s AND collect_method = %s AND started_at = %s
                       AND status = 'FAIL' AND error_cause = %s
                    """, (target['target_id'], SYSLOG, start, TLS_CAUSE)).fetchone()
                if not exists:
                    self._insert_fail(conn, target['target_id'], start, now, TLS_CAUSE,
                                      'Syslog TLS 수신은 지원하지 않습니다. 대상의 프로토콜을 UDP 또는 TCP 로 바꾸세요.')
            self.tls_done[target['target_id']] = start

    @staticmethod
    def _insert_fail(conn, target_id, started_at, finished_at, cause, message):
        conn.execute(
            """
            INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, finished_at, status,
                                     error_cause, error_message)
            VALUES (%s, %s, 'AUTO', %s, %s, 'FAIL', %s, %s)
            """, (target_id, SYSLOG, started_at, finished_at, cause, message))

    def refresh_targets(self, conn, force=False):
        now = now_utc()
        if not force and self.targets_loaded is not None and \
                (now - self.targets_loaded).total_seconds() < setting(conn, 'collect.target_refresh_sec'):
            return
        rows = conn.execute(
            """
            SELECT target_id, host(ip_address) AS ip, log_type_code, syslog_protocol
              FROM collect_target
             WHERE collect_method = 'SYSLOG' AND is_active AND deleted_at IS NULL
            """).fetchall()
        self.targets = {r['ip']: r for r in rows}  # 통째로 바꿔 끼운다 (수신 스레드는 잠금 없이 읽음)
        self.targets_loaded = now
        self.targets_ready.set()

    def recover(self, conn):
        """이전 프로세스가 남긴 RUNNING 작업 정리 + 대상 목록 첫 로드.

        - SYSLOG: 구간이 끝난 것은 SUCCESS 로 닫고, 지금 구간의 것은 이어서 쓴다.
        - REST_API(AUTO): 실행 도중 끊긴 것이므로 FAIL.
        """
        now = now_utc()
        window_min = setting(conn, 'collect.syslog_job_window_min')
        jobs = conn.execute(
            """
            SELECT job_id, target_id, started_at FROM collect_job
             WHERE collect_method = %s AND trigger_type = 'AUTO' AND status = 'RUNNING'
             ORDER BY started_at
            """, (SYSLOG,)).fetchall()
        for j in jobs:
            start, end = window_bounds(j['started_at'], window_min)
            if end <= now or j['target_id'] in self.windows:
                conn.execute("UPDATE collect_job SET status = 'SUCCESS', finished_at = LEAST(%s, now()) WHERE job_id = %s",
                             (end, j['job_id']))
            else:
                self.windows[j['target_id']] = Window(j['started_at'], end, j['job_id'])
        conn.execute(
            """
            UPDATE collect_job SET status = 'FAIL', finished_at = now(), error_cause = '수집기 재시작',
                   error_message = '수집 도중 수집기가 종료되었습니다.'
             WHERE collect_method = 'REST_API' AND trigger_type = 'AUTO' AND status = 'RUNNING'
            """)
        self.refresh_targets(conn, force=True)

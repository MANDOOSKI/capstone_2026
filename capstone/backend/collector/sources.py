"""수집 경로: Syslog UDP/TCP 수신, REST API 주기 수집(No 40), 파일 업로드 처리(No 41–42)."""
import http.client
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from database.db import connect
from services.common import config_value, iso, now_utc, truncate

from . import netpolicy
from .framing import TcpFramer, decode_file, decode_text, next_cron, normalize_ip, strip_frame
from .store import insert_chunked, setting

log = logging.getLogger(__name__)

REST = 'REST_API'
READ_CHUNK = 65536  # REST 응답 한 번에 읽는 크기(바이트)


# ───────────── Syslog ─────────────

def bind_sockets():
    """SYSLOG_BIND:SYSLOG_PORT 에 UDP · TCP 를 함께 연다. 실패하면 OSError (기동 중단)."""
    host, port = config_value('SYSLOG_BIND'), config_value('SYSLOG_PORT')
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    udp = socket.socket(family, socket.SOCK_DGRAM)
    udp.bind((host, port))
    tcp = socket.socket(family, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((host, port))
    tcp.listen()
    # 종료 신호를 확인하는 주기
    udp.settimeout(config_value('COLLECT_FLUSH_SEC'))
    tcp.settimeout(config_value('COLLECT_FLUSH_SEC'))
    return udp, tcp


def _accept_text(store, stats, ip, raw):
    stats.add(received=1)
    text, _ = decode_text(raw)
    if text:
        store.add(ip, text)


def udp_loop(sock, store, stats, stop):
    max_bytes = config_value('SYSLOG_MAX_MESSAGE_BYTES')
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(65535)  # UDP 데이터그램 최대 크기 (프로토콜 상수)
        except socket.timeout:
            continue
        except OSError as e:
            if stop.is_set():
                return
            log.warning('UDP 수신 오류: %s', e)
            stats.add(errors=1)
            continue
        msg = strip_frame(data)[:max_bytes]
        if msg:
            _accept_text(store, stats, normalize_ip(addr[0]), msg)


class TcpServer:
    """연결마다 스레드 1개. 활성 SYSLOG 대상 IP 만 받는다.

    전체 SYSLOG_MAX_TCP_CONN · IP 당 SYSLOG_MAX_TCP_CONN_PER_IP 초과는 즉시 끊고, SYSLOG_TCP_IDLE_SEC 동안 조용하면 끊는다.
    """

    def __init__(self, sock, store, stats, stop):
        self.sock, self.store, self.stats, self.stop = sock, store, stats, stop
        self.slots = threading.BoundedSemaphore(config_value('SYSLOG_MAX_TCP_CONN'))
        self.conns = {}    # socket → 처리 스레드
        self.per_ip = {}   # ip → 열린 연결 수
        self.lock = threading.Lock()

    def _admit(self, ip):
        """미등록 IP 는 dropped_unknown 에 집계하고 거절. TLS 대상(평문 수신 안 함)도 거절."""
        target = self.store.targets.get(ip)
        if target is None:
            self.stats.drop_unknown(ip, now_utc())
            return False
        if target['syslog_protocol'] == 'TLS':
            return False
        with self.lock:
            if self.per_ip.get(ip, 0) >= config_value('SYSLOG_MAX_TCP_CONN_PER_IP'):
                log.warning('IP 당 TCP 동시 연결 상한 초과로 %s 연결을 끊음', ip)
                self.stats.add(errors=1)
                return False
            if not self.slots.acquire(blocking=False):
                log.warning('TCP 동시 연결 상한 초과로 %s 연결을 끊음', ip)
                self.stats.add(errors=1)
                return False
            self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
        return True

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError as e:
                if self.stop.is_set():
                    return
                log.warning('TCP 연결 수락 오류: %s', e)
                continue
            ip = normalize_ip(addr[0])
            if not self._admit(ip):
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn, ip), name=f'syslog-tcp-{ip}', daemon=True).start()

    def _handle(self, conn, ip):
        framer = TcpFramer(config_value('SYSLOG_MAX_MESSAGE_BYTES'))
        conn.settimeout(config_value('SYSLOG_TCP_IDLE_SEC'))
        with self.lock:
            self.conns[conn] = threading.current_thread()
        try:
            while True:
                try:
                    data = conn.recv(65536)
                except (socket.timeout, OSError):
                    break
                if not data:
                    break
                for msg in framer.feed(data):
                    _accept_text(self.store, self.stats, ip, msg)
            for msg in framer.close():
                _accept_text(self.store, self.stats, ip, msg)
        finally:
            with self.lock:
                self.conns.pop(conn, None)
                if self.per_ip[ip] <= 1:
                    del self.per_ip[ip]
                else:
                    self.per_ip[ip] -= 1
                self.slots.release()
            conn.close()

    def close_all(self):
        """종료 시: 열린 연결을 끊어 각 스레드가 남은 메시지를 버퍼에 넣고 끝나게 한다."""
        with self.lock:
            conns = list(self.conns.items())
        for c, _ in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for _, t in conns:
            t.join(config_value('COLLECT_FLUSH_SEC'))


# ───────────── REST API 주기 수집 ─────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # 3xx 를 따라가지 않고 HTTPError 로 처리


_allow = None


def allowlist():
    """REST_ALLOWED_PRIVATE 파싱 결과 (처음 한 번). 잘못된 항목은 에러 로그를 남기고 무시."""
    global _allow
    if _allow is None:
        entries, errors = netpolicy.parse_allowlist(config_value('REST_ALLOWED_PRIVATE'))
        for item in errors:
            log.error('REST_ALLOWED_PRIVATE 항목 형식 오류로 무시: %r (IP:포트 · [IPv6]:포트 · CIDR)', item)
        _allow = entries
    return _allow


def _pinned(cls):
    """연결 직전에 호스트를 해석 · 검사하고, 검사를 통과한 IP 로만 소켓을 여는 연결 클래스 (DNS 재바인딩 방지).

    Host 헤더 · TLS SNI · 인증서 검증은 conn.host(원래 이름) 그대로 쓰인다.
    """
    def make(host, **kwargs):
        conn = cls(host, **kwargs)
        ip = netpolicy.resolve_checked(conn.host, conn.port, allowlist())[0]
        conn._create_connection = lambda addr, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None:             socket.create_connection((ip, addr[1]), timeout, source_address)
        return conn
    return make


class _PinnedHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_pinned(http.client.HTTPConnection), req)


class _PinnedHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_pinned(http.client.HTTPSConnection), req, context=self._context)


# 환경변수 프록시는 쓰지 않는다 (프록시를 거치면 위 주소 검사가 의미 없어짐)
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _PinnedHTTP, _PinnedHTTPS)


class RestError(Exception):
    def __init__(self, cause, message):
        super().__init__(message)
        self.cause, self.message = cause, message


def fetch_json_array(url, token, since):
    """GET url?since=… → 항목 목록. 실패는 RestError(error_cause, error_message)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.netloc:
        raise RestError('URL 오류', f'http/https URL 만 지원합니다: {truncate(url, 200)}')
    if since is not None:
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True) + [('since', since)]
        url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))
    headers = {'Accept': 'application/json'}
    if token is not None:
        headers['Authorization'] = f'Bearer {token}'
    limit = config_value('REST_MAX_RESPONSE_BYTES')
    total = config_value('REST_TOTAL_TIMEOUT_SEC')
    began = time.monotonic()
    try:
        # REST_TIMEOUT_SEC 는 소켓 단위(연결 · 한 번의 읽기). 조금씩 계속 보내는 서버는 REST_TOTAL_TIMEOUT_SEC 로 끊는다
        with _opener.open(urllib.request.Request(url, headers=headers), timeout=config_value('REST_TIMEOUT_SEC')) as r:
            chunks, size = [], 0
            while size <= limit:
                if time.monotonic() - began > total:
                    raise RestError('REST API 응답 시간 초과', f'전체 응답 시간이 {total}초를 넘었습니다.')
                chunk = r.read1(READ_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            body = b''.join(chunks)
    except netpolicy.BlockedAddress as e:
        raise RestError('내부 주소 차단', str(e)) from e
    except urllib.error.HTTPError as e:
        raise RestError('HTTP 오류', f'HTTP {e.code} {e.reason}') from e
    except (TimeoutError, socket.timeout) as e:
        raise RestError('REST API 응답 시간 초과', str(e) or 'timeout') from e
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise RestError('REST API 응답 시간 초과', str(e.reason) or 'timeout') from e
        raise RestError('연결 실패', str(e.reason)) from e
    except OSError as e:
        raise RestError('연결 실패', str(e)) from e
    if len(body) > limit:
        raise RestError('응답 크기 초과', f'응답이 {limit}바이트를 넘었습니다.')
    try:
        data = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as e:
        raise RestError('JSON 형식 아님', truncate(str(e), 500)) from e
    if not isinstance(data, list):
        raise RestError('JSON 형식 아님', '응답이 JSON 배열이 아닙니다.')
    return data


def credential(ref):
    """api_credential_ref → 토큰 (.env 의 같은 이름 환경변수). None 이면 인증 없이 요청."""
    if ref is None:
        return None
    # 접두사를 강제해 DB_PASSWORD · SECRET_KEY 등 앱 설정 환경변수가 외부로 나가지 않게 한다
    if not re.fullmatch(re.escape(config_value('REST_TOKEN_PREFIX')) + r'[A-Z0-9_]{1,50}', ref):
        raise RestError('인증 참조 이름 형식 오류',
                        f"인증 참조 이름은 {config_value('REST_TOKEN_PREFIX')} 로 시작하는 대문자 · 숫자 · _ 여야 합니다.")
    token = os.environ.get(ref)
    if not token:
        raise RestError('인증 정보 없음', f'환경변수 {ref} 가 없습니다.')
    return token


class RestScheduler:
    """REST_API 활성 대상을 collect_cron(KST) 에 따라 실행. 놓친 회차는 따라잡지 않고, 실행 중이면 그 회차는 건너뜀."""

    def __init__(self, config, stats, stop):
        self.config, self.stats, self.stop = config, stats, stop
        self.plans = {}       # target_id → (cron, 다음 실행 시각)
        self.running = set()
        self.lock = threading.Lock()

    def run(self):
        while not self.stop.is_set():
            wait = None
            try:
                with connect(self.config) as conn:
                    wait = setting(conn, 'collect.target_refresh_sec')
                    targets = conn.execute(
                        """
                        SELECT target_id, api_url, api_credential_ref, collect_cron, log_type_code
                          FROM collect_target
                         WHERE collect_method = %s AND is_active AND deleted_at IS NULL
                        """, (REST,)).fetchall()
                wait = min(wait, self._schedule(targets))
            except Exception:  # noqa: BLE001
                log.exception('REST 수집 일정 확인 실패')
                self.stats.add(errors=1)
            self.stop.wait(wait or config_value('COLLECT_FLUSH_SEC'))

    def _schedule(self, targets):
        """실행할 대상을 띄우고, 다음 예정까지 남은 초를 돌려준다."""
        now = now_utc()
        ids = {t['target_id'] for t in targets}
        for gone in set(self.plans) - ids:
            del self.plans[gone]
        soonest = float('inf')
        for t in targets:
            plan = self.plans.get(t['target_id'])
            if plan is None or plan[0] != t['collect_cron']:
                try:
                    plan = (t['collect_cron'], next_cron(t['collect_cron'] or '', now))
                except ValueError:  # 같은 표현식이면 다시 계산하지 않으므로 한 번만 기록된다
                    log.error('대상 #%s cron 형식 오류: %r', t['target_id'], t['collect_cron'])
                    self.plans[t['target_id']] = (t['collect_cron'], None)
                    continue
                self.plans[t['target_id']] = plan
            if plan[1] is None:
                continue
            if plan[1] <= now:
                self.plans[t['target_id']] = (plan[0], next_cron(plan[0], now))
                with self.lock:
                    busy = t['target_id'] in self.running
                    if not busy:
                        self.running.add(t['target_id'])
                if busy:
                    log.warning('대상 #%s 이전 REST 수집이 진행 중이라 이번 회차는 건너뜀', t['target_id'])
                else:
                    threading.Thread(target=self._run_one, args=(t,), name=f'rest-{t["target_id"]}', daemon=True).start()
            soonest = min(soonest, (self.plans[t['target_id']][1] - now).total_seconds())
        return max(soonest, 0)

    def _run_one(self, t):
        try:
            collect_rest(self.config, t, self.stats)
        except Exception:  # noqa: BLE001
            log.exception('대상 #%s REST 수집 실패', t['target_id'])
            self.stats.add(errors=1)
        finally:
            with self.lock:
                self.running.discard(t['target_id'])


def collect_rest(config, t, stats):
    """REST 수집 1회 = collect_job 1건(AUTO). since 는 마지막 SUCCESS 작업의 시작 시각."""
    with connect(config) as conn:
        conn.autocommit = True
        since = conn.execute(
            """
            SELECT max(started_at) AS t FROM collect_job
             WHERE target_id = %s AND collect_method = %s AND status = 'SUCCESS'
            """, (t['target_id'], REST)).fetchone()['t']
        started = now_utc()
        job_id = conn.execute(
            """
            INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, status)
            VALUES (%s, %s, 'AUTO', %s, 'RUNNING') RETURNING job_id
            """, (t['target_id'], REST, started)).fetchone()['job_id']
        try:
            items = fetch_json_array(t['api_url'] or '', credential(t['api_credential_ref']),
                                     None if since is None else iso(since))
        except RestError as e:
            log.warning('대상 #%s REST 수집 실패: %s — %s', t['target_id'], e.cause, e.message)
            stats.add(errors=1)
            conn.execute(
                """
                UPDATE collect_job SET status = 'FAIL', finished_at = now(), error_cause = %s, error_message = %s
                 WHERE job_id = %s
                """, (truncate(e.cause, 200), e.message, job_id))
            return
        rows = []
        for item in items:
            text = json.dumps(item, ensure_ascii=False).replace('\x00', '')
            rows.append((started, None, text))
        try:
            with conn.transaction():
                stored, dup = insert_chunked(conn, t['target_id'], job_id, t['log_type_code'], rows,
                                             setting(conn, 'collect.dedup_window_min'))
                conn.execute(
                    """
                    UPDATE collect_job SET status = 'SUCCESS', finished_at = now(),
                           collected_count = %s, duplicate_count = %s
                     WHERE job_id = %s
                    """, (stored, dup, job_id))
                conn.execute('UPDATE collect_target SET last_collected_at = %s WHERE target_id = %s',
                             (started, t['target_id']))
        except Exception as e:
            conn.execute(
                """
                UPDATE collect_job SET status = 'FAIL', finished_at = now(), error_cause = %s, error_message = %s
                 WHERE job_id = %s
                """, ('저장 오류', truncate(str(e), 1000), job_id))
            raise
        stats.add(received=len(rows), stored=stored, duplicate=dup)
        log.info('대상 #%s REST 수집: %d건 저장, 중복 %d건', t['target_id'], stored, dup)


# ───────────── 파일 업로드 처리 ─────────────

PICK_UPLOAD_SQL = """
    SELECT j.job_id, j.target_id, f.file_id, f.stored_path, f.log_type_code
      FROM collect_job j JOIN upload_file f ON f.file_id = j.file_id
     WHERE j.trigger_type = 'MANUAL' AND j.status = 'RUNNING' AND j.finished_at IS NULL
     ORDER BY j.job_id
     LIMIT 1
       FOR UPDATE OF j SKIP LOCKED
"""


def upload_loop(config, stats, stop):
    while not stop.is_set():
        try:
            while not stop.is_set() and process_one_upload(config, stats):
                pass
        except Exception:  # noqa: BLE001
            log.exception('업로드 처리 실패')
            stats.add(errors=1)
        stop.wait(config_value('UPLOAD_POLL_SEC'))


def _upload_path(stored_path):
    """stored_path(UPLOAD_DIR 기준 상대 경로 또는 절대 경로)가 UPLOAD_DIR 안에 있을 때만 경로를 돌려준다."""
    base = os.path.realpath(config_value('UPLOAD_DIR'))
    path = os.path.realpath(os.path.join(base, stored_path))
    return path if os.path.commonpath([base, path]) == base else None


def process_one_upload(config, stats):
    """대기 중인 MANUAL 작업 1건 처리. 처리했으면 True.

    작업 행 잠금을 쥔 한 트랜잭션에서 적재 · 마감까지 끝낸다 → 도중에 죽으면 전부 롤백되고 다음 실행에서 다시 처리.
    묶음(COLLECT_BATCH_SIZE)마다 SAVEPOINT 를 두어 일부 실패는 PARTIAL 로 남긴다.
    """
    job_id = None
    try:
        with connect(config) as conn:
            job = conn.execute(PICK_UPLOAD_SQL).fetchone()
            if job is None:
                return False
            job_id = job['job_id']
            _process_upload(conn, job, stats)
        return True
    except Exception as e:
        if job_id is None:
            raise
        # 위 with 를 벗어나며 롤백 · 잠금 해제됨. 같은 작업을 계속 다시 잡아 큐가 막히지 않도록 별도 연결로 FAIL 마감
        log.exception('업로드 작업 #%s 처리 중 오류', job_id)
        stats.add(errors=1)
        with connect(config) as conn:
            conn.execute(
                """
                UPDATE collect_job SET status = 'FAIL', finished_at = now(), error_cause = '처리 중 오류', error_message = %s
                 WHERE job_id = %s AND status = 'RUNNING' AND finished_at IS NULL
                """, (truncate(f'{type(e).__name__}: {e}', 200), job_id))
        return True


def _process_upload(conn, job, stats):
    def finish(status, stored=0, dup=0, cause=None, message=None):
        conn.execute(
            """
            UPDATE collect_job SET status = %s, finished_at = now(), collected_count = %s, duplicate_count = %s,
                   error_cause = %s, error_message = %s
             WHERE job_id = %s
            """, (status, stored, dup, cause, message, job['job_id']))

    path = _upload_path(job['stored_path'])
    try:
        if path is None:
            raise OSError('UPLOAD_DIR 밖의 경로입니다.')
        with open(path, 'rb') as f:
            data = f.read()  # ponytail: 파일 전체를 메모리에 올림. 대용량 업로드를 허용하면 스트리밍으로 바꿀 것
    except OSError as e:
        finish('FAIL', cause='파일 읽기 실패', message=f'{job["stored_path"]}: {e}')
        stats.add(errors=1)
        return True

    text, encoding = decode_file(data)
    if text is None:
        conn.execute('UPDATE upload_file SET encoding = NULL WHERE file_id = %s', (job['file_id'],))
        finish('FAIL', cause='인코딩 감지 실패', message='UTF-8 · CP949 로 읽을 수 없는 파일입니다.')
        stats.add(errors=1)
        return True
    conn.execute('UPDATE upload_file SET encoding = %s WHERE file_id = %s', (encoding, job['file_id']))

    received = now_utc()
    rows = [(received, None, line) for line in text.splitlines() if line.strip()]
    size = config_value('COLLECT_BATCH_SIZE')
    dedup_min = setting(conn, 'collect.dedup_window_min')
    stored = dup = failed = 0
    last_error = None
    for i in range(0, len(rows), size):
        chunk = rows[i:i + size]
        try:
            with conn.transaction():  # SAVEPOINT
                s, d = insert_chunked(conn, job['target_id'], job['job_id'], job['log_type_code'], chunk, dedup_min)
            stored += s
            dup += d
        except Exception as e:  # noqa: BLE001
            log.warning('업로드 작업 #%s 일부 저장 실패: %s', job['job_id'], e)
            failed += len(chunk)
            last_error = e
    if failed == 0:
        finish('SUCCESS', stored, dup)
    else:
        stats.add(errors=1)
        finish('PARTIAL' if stored or dup else 'FAIL', stored, dup, '저장 오류',
               truncate(f'{failed}줄 저장 실패: {last_error}', 1000))
    if stored:
        conn.execute('UPDATE collect_target SET last_collected_at = %s WHERE target_id = %s',
                     (received, job['target_id']))
    stats.add(received=len(rows), stored=stored, duplicate=dup)
    log.info('업로드 작업 #%s 처리: %d줄 저장, 중복 %d, 실패 %d (%s)', job['job_id'], stored, dup, failed, encoding)
    return True

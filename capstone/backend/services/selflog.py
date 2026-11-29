"""SIEM 자체 기록 (Q6). 로그인 · 잠금 · 로그아웃 · 관리자 작업을 로컬 syslog(authpriv)로 남긴다.

형식 (코더 A 파서와의 공유 계약): `event=<이름> key=value ...`
- 키는 [a-z_]+. 값에 공백 · " · = 가 있으면 "..." 로 감싸고 안의 " 와 \\ 는 \\ 로 이스케이프. 제어문자는 제거.
- 비밀번호 · 토큰 · 해시 · 세션 토큰은 절대 넣지 않는다 (호출하는 쪽이 넘기지 않는다).

요청 안에서는 DB 트랜잭션이 커밋된 뒤에만 보낸다 (database.db.Connection.after_commit).
롤백되면 버린다. 요청 밖(CLI 등)에서는 바로 큐에 넣는다.
전송은 크기 제한 큐(SELFLOG_QUEUE_MAX) + 데몬 스레드 하나가 한다. syslog 가 막혀도 요청은 기다리지 않고,
큐가 가득 차면 버리고 dropped 만 센다. 프로세스 종료 시 남은 큐를 짧게(EXIT_FLUSH_SEC) 비운다.
"""
import atexit
import logging
import queue
import re
import syslog
import threading
import time

from flask import has_request_context

from services.common import config_value

log = logging.getLogger(__name__)

NOTICE, WARNING = syslog.LOG_NOTICE, syslog.LOG_WARNING
_KEY = re.compile(r'[a-z_]+')
_CTRL = re.compile(r'[\x00-\x1f\x7f-\x9f]')
_NEEDS_QUOTE = re.compile(r'[\s"=]')
_opened = False
EXIT_FLUSH_SEC = 2.0   # 종료 시 남은 기록을 비우는 최대 시간
_queue = None
_queue_lock = threading.Lock()
dropped = 0            # 큐가 가득 차 버린 건수 (프로세스 누적)


def quote(value):
    """값 하나를 계약 형식으로. 빈 값은 ""."""
    s = _CTRL.sub('', str(value))
    if s == '' or _NEEDS_QUOTE.search(s):
        s = '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
    return s


def format_message(event, **fields):
    """event=<이름> key=value ... (None 값은 생략)."""
    parts = [f'event={quote(event)}']
    for k, v in fields.items():
        if not _KEY.fullmatch(k):
            raise ValueError(f'잘못된 키: {k}')
        if v is not None:
            parts.append(f'{k}={quote(v)}')
    return ' '.join(parts)


def record(conn, event, level=NOTICE, **fields):
    """기록 예약. conn 이 커밋되면 전송, 롤백되면 버림. 요청 밖이거나 conn 이 없으면 즉시 전송."""
    try:
        if not config_value('SIREN_SYSLOG_ENABLED'):
            return
        msg = format_message(event, **fields)
    except Exception:   # 기록 실패가 업무 요청을 실패시키면 안 된다
        log.exception('자체 기록 형식 오류')
        return
    pending = getattr(conn, 'after_commit', None)
    if has_request_context() and pending is not None:
        pending.append(lambda: _enqueue(level, msg))
    else:
        _enqueue(level, msg)


def _enqueue(level, msg):
    """절대 막히지 않는다. 큐가 가득 차면 버리고 센다."""
    global _queue, dropped
    try:
        if _queue is None:
            with _queue_lock:
                if _queue is None:
                    q = queue.Queue(maxsize=config_value('SELFLOG_QUEUE_MAX'))
                    threading.Thread(target=_worker, args=(q,), name='selflog', daemon=True).start()
                    atexit.register(_flush, q)
                    _queue = q
        _queue.put_nowait((level, msg))
    except queue.Full:
        dropped += 1   # ponytail: GIL 기준 근사치 카운트. 정확한 값이 필요하면 lock
    except Exception:
        log.exception('자체 기록 큐 오류')


def _worker(q):
    while True:
        _send(*q.get())


def _flush(q):
    deadline = time.monotonic() + EXIT_FLUSH_SEC
    while time.monotonic() < deadline:
        try:
            _send(*q.get_nowait())
        except queue.Empty:
            return


def _send(level, msg):
    global _opened
    try:
        if not _opened:
            syslog.openlog(config_value('SIREN_SYSLOG_IDENT'), syslog.LOG_PID, syslog.LOG_AUTHPRIV)
            _opened = True
        syslog.syslog(level, msg)
    except Exception:
        log.exception('자체 기록 전송 실패')


if __name__ == '__main__':   # 형식 자가 확인: python -m services.selflog
    assert format_message('login_failed', user='admin', src_ip='192.168.56.1', reason='BAD_PASSWORD') == \
        'event=login_failed user=admin src_ip=192.168.56.1 reason=BAD_PASSWORD'
    assert quote('a b') == '"a b"'
    assert quote('x="y"') == '"x=\\"y\\""'
    assert quote('a\\b c') == '"a\\\\b c"'
    assert quote('ab\\c') == 'ab\\c'            # 공백 · " · = 가 없으면 감싸지 않는다
    assert quote('evil\nevent=fake') == '"evilevent=fake"'   # 제어문자 제거로 줄 위조 불가
    assert quote('') == '""' and quote('\x00\x1b') == '""'
    assert format_message('logout', user=None, src_ip='::1') == 'event=logout src_ip=::1'
    try:
        format_message('x', Bad=1)
        raise AssertionError
    except ValueError:
        pass
    print('ok')

"""수집기 순수 함수: 원문 디코딩 · TCP 프레이밍 · 수집 구간 계산 · cron 다음 실행 시각.

DB · 소켓을 쓰지 않으므로 단독으로 검증할 수 있다.
"""
import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone

from croniter import croniter

from services.common import KST

ENCODINGS = (('utf-8', 'UTF-8'), ('cp949', 'CP949'))


def decode_text(data):
    """bytes → (문자열, 인코딩 이름). UTF-8 → CP949 순. 둘 다 실패하면 (replace 디코딩, None).

    길이 상한으로 잘라 낸 끝의 멀티바이트 조각 하나는 버리고 UTF-8 로 인정한다.
    NUL 문자는 PostgreSQL TEXT 가 거부하므로 제거한다.
    """
    for codec, name in ENCODINGS:
        try:
            return data.decode(codec).replace('\x00', ''), name
        except UnicodeDecodeError as e:
            if codec == 'utf-8' and e.reason == 'unexpected end of data':
                try:
                    return data[:e.start].decode(codec).replace('\x00', ''), name
                except UnicodeDecodeError:
                    pass
    return data.decode('utf-8', errors='replace').replace('\x00', ''), None


def decode_file(data):
    """업로드 파일 전체 → (문자열, 인코딩 이름) 또는 (None, None). 줄 단위 replace 는 하지 않는다."""
    if data.startswith(b'\xef\xbb\xbf'):
        data = data[3:]
    for codec, name in ENCODINGS:
        try:
            return data.decode(codec).replace('\x00', ''), name
        except UnicodeDecodeError:
            pass
    return None, None


def dedup_hash(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def normalize_ip(ip):
    """소켓 주소 → collect_target.ip_address 와 비교할 문자열. IPv4-mapped IPv6 는 IPv4 로."""
    try:
        a = ipaddress.ip_address(ip.split('%')[0])
    except ValueError:
        return ip
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


def strip_frame(msg):
    """UDP 데이터그램 · 줄 끝의 CR/LF/NUL 제거."""
    return msg.rstrip(b'\r\n\x00')


class TcpFramer:
    """Syslog TCP 스트림 → 메시지 목록 (RFC6587).

    - octet-counting: "<길이> <메시지>" (첫 바이트가 숫자)
    - non-transparent: 줄바꿈(LF) 구분 (첫 바이트가 '<' 등)
    max_bytes 를 넘는 메시지는 앞부분만 내보내고 나머지는 버린다 (메모리 상한).
    """

    MAX_LEN_DIGITS = 10  # octet-counting 길이 필드 최대 자릿수 (프로토콜 상수)

    def __init__(self, max_bytes):
        self.max = max_bytes
        self.buf = b''
        self.skip = 0           # octet-counting 으로 버려야 할 남은 바이트 수
        self.skip_line = False  # 긴 줄의 나머지를 줄바꿈까지 버리는 중

    def feed(self, data):
        self.buf += data
        out = []
        while self.buf:
            if self.skip:
                n = min(self.skip, len(self.buf))
                self.buf = self.buf[n:]
                self.skip -= n
                continue
            if self.skip_line:
                i = self.buf.find(b'\n')
                if i < 0:
                    self.buf = b''
                    break
                self.buf = self.buf[i + 1:]
                self.skip_line = False
                continue
            if self.buf[:1].isdigit():
                sp = self.buf.find(b' ', 0, self.MAX_LEN_DIGITS + 1)
                head = self.buf[:sp] if sp > 0 else self.buf[:self.MAX_LEN_DIGITS + 1]
                if sp > 0 and head.isdigit():
                    n = int(head)
                    body = self.buf[sp + 1:]
                    if len(body) >= n:
                        if n:
                            out.append(body[:min(n, self.max)])
                        self.buf = body[n:]
                        continue
                    if len(body) >= self.max:  # 상한까지 받았으면 먼저 내보내고 나머지는 버림
                        out.append(body[:self.max])
                        self.skip = n - len(body)
                        self.buf = b''
                    break  # 나머지 수신 대기
                if sp < 0 and head.isdigit() and len(head) <= self.MAX_LEN_DIGITS:
                    break  # 길이 필드 수신 중
                # 숫자로 시작하지만 octet-counting 형식이 아님 → 줄 단위로 처리
            i = self.buf.find(b'\n')
            if i >= 0:
                line = strip_frame(self.buf[:i])
                self.buf = self.buf[i + 1:]
                if line:
                    out.append(line[:self.max])
                continue
            if len(self.buf) > self.max:
                out.append(self.buf[:self.max])
                self.buf = b''
                self.skip_line = True
            break
        return out

    def close(self):
        """연결 종료 시 줄바꿈 없이 남은 마지막 메시지."""
        rest = b'' if (self.skip or self.skip_line) else strip_frame(self.buf)
        self.buf = b''
        return [rest[:self.max]] if rest else []


def window_bounds(t, window_min):
    """t(UTC aware)가 속한 수집 구간 (시작, 끝) — UTC. KST 자정 기준 window_min 분 단위.

    window_min 이 1440 의 약수가 아니면 하루의 마지막 구간은 다음 KST 자정에서 끝난다.
    """
    k = t.astimezone(KST)
    midnight = k.replace(hour=0, minute=0, second=0, microsecond=0)
    minutes = int((k - midnight).total_seconds() // 60)
    start = midnight + timedelta(minutes=minutes - minutes % window_min)
    end = min(start + timedelta(minutes=window_min), midnight + timedelta(days=1))  # KST 는 일광절약시간 없음
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


def next_cron(expr, after):
    """cron 표현식(KST)의 after 이후 다음 실행 시각 (UTC aware). 형식 오류는 ValueError."""
    if not croniter.is_valid(expr):
        raise ValueError(f'cron 형식 오류: {expr}')
    nxt = croniter(expr, after.astimezone(KST)).get_next(datetime)
    return nxt.astimezone(timezone.utc)


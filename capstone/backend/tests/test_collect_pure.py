"""수집기 순수 함수 (DB · 소켓 없음)."""
from datetime import datetime, timedelta, timezone

import pytest

import run  # noqa: F401  (환경 설정 + sys.path)
from collector.framing import (TcpFramer, decode_file, decode_text, next_cron, normalize_ip, strip_frame,
                               window_bounds)
from services.common import KST

MAX = 16   # 프레이머 테스트용 작은 상한 (설정값이 아니라 테스트 입력 크기)


# ───────── TCP 프레이밍 ─────────

def test_framer_newline_and_crlf():  # No 25
    f = TcpFramer(MAX)
    assert f.feed(b'a\nb\r\n\nc\n') == [b'a', b'b', b'c']


def test_framer_split_reads():
    f = TcpFramer(MAX)
    assert f.feed(b'he') == []
    assert f.feed(b'llo\nwor') == [b'hello']
    assert f.feed(b'ld\n') == [b'world']


def test_framer_octet_counting_and_split():
    f = TcpFramer(1000)
    assert f.feed(b'5 hello5 world') == [b'hello', b'world']
    assert f.feed(b'11 line1\nli') == []        # 길이 필드 이후 본문이 아직 덜 옴
    assert f.feed(b'ne2') == [b'line1\nline2']   # 본문의 줄바꿈은 그대로


def test_framer_octet_split_in_length_field():
    f = TcpFramer(1000)
    assert f.feed(b'1') == []
    assert f.feed(b'2 hello') == []
    assert f.feed(b' world!') == [b'hello world!']


def test_framer_truncates_long_newline_message():
    f = TcpFramer(MAX)
    out = f.feed(b'x' * (MAX * 3) + b'\nok\n')
    assert out == [b'x' * MAX, b'ok']


def test_framer_truncates_long_line_across_reads():
    f = TcpFramer(MAX)
    out = f.feed(b'y' * (MAX + 5))
    assert out == [b'y' * MAX]
    assert f.feed(b'y' * 100) == []             # 나머지는 줄바꿈까지 버림
    assert f.feed(b'zz\nnext\n') == [b'next']


def test_framer_truncates_long_octet_message():
    f = TcpFramer(MAX)
    n = MAX * 5
    msg = b'a' * n
    assert f.feed(b'%d %s2 ok' % (n, msg)) == [b'a' * MAX, b'ok']


def test_framer_truncates_long_octet_split():
    f = TcpFramer(MAX)
    n = MAX * 5
    assert f.feed(b'%d ' % n + b'a' * (MAX + 2)) == [b'a' * MAX]
    assert f.feed(b'a' * (n - MAX - 2) + b'2 ok') == [b'ok']


def test_framer_close_returns_unterminated_rest():
    f = TcpFramer(MAX)
    assert f.feed(b'<13>last') == []
    assert f.close() == [b'<13>last']
    assert f.close() == []


def test_framer_digit_start_non_octet_line():
    f = TcpFramer(1000)
    assert f.feed(b'2026-11-29 error happened\n') == [b'2026-11-29 error happened']


def test_strip_frame_and_normalize_ip():
    assert strip_frame(b'abc\r\n\x00') == b'abc'
    assert normalize_ip('::ffff:10.1.2.3') == '10.1.2.3'
    assert normalize_ip('10.1.2.3') == '10.1.2.3'
    assert normalize_ip('fe80::1%eth0') == 'fe80::1'


# ───────── 디코딩 ─────────

def test_decode_utf8():
    assert decode_text('한글 로그'.encode('utf-8')) == ('한글 로그', 'UTF-8')


def test_decode_cp949():
    assert decode_text('한글 로그'.encode('cp949')) == ('한글 로그', 'CP949')


def test_decode_truncated_utf8_tail_dropped():
    raw = '가나다'.encode('utf-8')[:-1]
    assert decode_text(raw) == ('가나', 'UTF-8')


def test_decode_removes_nul():
    assert decode_text(b'a\x00b\x00') == ('ab', 'UTF-8')


def test_decode_undecodable_returns_none_encoding():
    text, enc = decode_text(b'ok \xff\xff\xff')
    assert enc is None and '\x00' not in text and text.startswith('ok')


def test_decode_file_bom_cp949_and_failure():
    assert decode_file(b'\xef\xbb\xbfabc') == ('abc', 'UTF-8')
    assert decode_file('가나'.encode('cp949')) == ('가나', 'CP949')
    assert decode_file(b'ab\xff\xff\xffcd') == (None, None)


# ───────── KST 구간 ─────────

def _kst(*a):
    return datetime(*a, tzinfo=KST)


@pytest.mark.parametrize('window', [1, 5, 60, 90, 1440])
def test_window_bounds_divisors_and_midnight_start(window):
    t = _kst(2026, 11, 29, 10, 37, 12)
    s, e = window_bounds(t.astimezone(timezone.utc), window)
    mid = _kst(2026, 11, 29, 0, 0, 0)
    mins = int((t - mid).total_seconds() // 60)
    exp_s = mid + timedelta(minutes=mins - mins % window)
    assert s == exp_s.astimezone(timezone.utc)
    assert e == min(exp_s + timedelta(minutes=window), mid + timedelta(days=1)).astimezone(timezone.utc)
    assert s <= t < e


def test_window_bounds_non_divisor_last_window_ends_at_midnight():
    w = 7   # 1440 % 7 != 0
    assert 1440 % w != 0
    t = _kst(2026, 11, 29, 23, 59, 30)
    s, e = window_bounds(t, w)
    assert e == _kst(2026, 11, 30, 0, 0, 0)
    assert s == _kst(2026, 11, 29, 0, 0, 0) + timedelta(minutes=(1439 - 1439 % w))
    # 다음 날 첫 구간은 자정에서 다시 시작
    s2, e2 = window_bounds(_kst(2026, 11, 30, 0, 0, 1), w)
    assert s2 == _kst(2026, 11, 30, 0, 0, 0) and e2 == s2 + timedelta(minutes=w)


def test_window_bounds_exact_boundary_belongs_to_next():
    s, e = window_bounds(_kst(2026, 11, 29, 11, 0, 0), 60)
    assert s == _kst(2026, 11, 29, 11, 0, 0)


def test_window_bounds_continuous_across_day_for_non_divisor():
    w = 7
    t = _kst(2026, 11, 29, 0, 0, 0)
    prev_end = None
    n = 0
    while t < _kst(2026, 11, 30, 0, 0, 0):
        s, e = window_bounds(t, w)
        if prev_end is not None:
            assert s == prev_end
        prev_end = e
        t = e
        n += 1
    assert prev_end == _kst(2026, 11, 30, 0, 0, 0)
    assert n == -(-1440 // w)


# ───────── cron ─────────

def test_next_cron_kst():
    after = datetime(2026, 1, 1, 18, 0, tzinfo=timezone.utc)      # KST 2026-01-02 03:00
    assert next_cron('0 2 * * *', after) == _kst(2026, 1, 3, 2, 0).astimezone(timezone.utc)
    after = _kst(2026, 1, 1, 1, 0).astimezone(timezone.utc)
    assert next_cron('0 2 * * *', after) == _kst(2026, 1, 1, 2, 0).astimezone(timezone.utc)


def test_next_cron_step_and_invalid():
    after = _kst(2026, 1, 1, 0, 2, 30).astimezone(timezone.utc)
    assert next_cron('*/5 * * * *', after) == _kst(2026, 1, 1, 0, 5).astimezone(timezone.utc)
    with pytest.raises(ValueError):
        next_cron('not a cron', after)

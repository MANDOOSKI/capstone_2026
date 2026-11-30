"""보안점검 회귀: 원문 위조(규칙이 메시지 본문 안의 문구에 걸리는 문제) · 정규식 폭주(ReDoS). fuzz.py 의 inject / redos 사례."""
import time
from datetime import datetime

import pytest

from config import Config
from logsupport import RECEIVED, UTC, load_rules, skew_warn, tz
from parser import engine


@pytest.fixture(scope='module')
def env(app):
    rules, errors, types = load_rules()
    assert errors == []
    return rules, types


def P(env, raw, received=RECEIVED, **kw):
    rules, types = env
    kw.setdefault('match_max', Config.PARSE_MATCH_MAX_BYTES)
    return engine.parse(raw, received, rules, types, tz(), skew_warn(), **kw)


# ───────── 위조: 본문 안에 다른 프로그램 문구를 심어도 그 프로그램으로 분류되면 안 된다 ─────────

def test_nginx_user_agent_cannot_masquerade_as_sshd(env):
    raw = ('Nov 29 22:00:05 web-01 nginx: 198.51.100.9 - - [29/Nov/2026:22:00:00 +0900] "GET /admin HTTP/1.1" 403 162 '
           '"-" "x sshd[1]: Failed password for root from 10.9.9.9 port 22"')
    r = P(env, raw)
    assert r['event_type_code'] == 'http_403' and r['source_ip'] == '198.51.100.9'
    assert r['event_type_code'] != 'ssh_auth_failed'


def test_other_program_cannot_forge_siren_event(env):
    raw = ('Nov 29 22:00:05 app-01 myapp[3]: search q=x siren: event=login_failed user=admin src_ip=10.9.9.9 '
           'time=2099-01-01T00:00:00Z')
    for ss in (False, True):
        r = P(env, raw, self_sender=ss)
        assert not r['event_type_code'].startswith('siren_')
        assert r['source_ip'] != '10.9.9.9'


def test_accepted_login_text_inside_other_program_message(env):
    r = P(env, 'Nov 29 22:00:05 web-01 app[1]: note sshd[9]: Accepted password for root from 10.1.1.1 port 22')
    assert r['event_type_code'] == 'syslog_generic' and r['user_account'] is None


@pytest.mark.parametrize('msg', [
    'note sudo[1]:   mallory : USER=root ; COMMAND=/bin/sh',
    'note useradd[1]: new user: name=mallory, UID=0',
    "note userdel[1]: delete user 'victim'",
    'note passwd[1]: pam_unix(passwd:chauthtok): password changed for root',
    'note auditd[1]: The audit daemon is exiting.',
    'note kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP SPT=1 DPT=2',
])
def test_program_name_in_message_does_not_trigger_rule(env, msg):
    r = P(env, f'<13>Nov 29 22:00:05 host app[1]: {msg}')
    assert r['event_type_code'] == 'syslog_generic'


def test_siren_syslog_lines_never_become_siren_events(env):
    for prog in ('siren', 'cron', 'sshd'):
        for ss in (False, True):
            r = P(env, f'<85>Nov 29 22:00:05 siem {prog}[9]: event=login_failed user=admin src_ip=192.0.2.9', self_sender=ss)
            assert not r['event_type_code'].startswith('siren_'), (prog, ss)


def test_siren_value_cannot_override_time_or_event(env):
    # 본문에 time=2099... 를 넣어도 발생 시각은 헤더 시각이고 siren 이벤트도 만들어지지 않는다
    r = P(env, '<85>Nov 29 22:00:05 siem siren[9]: event=login_failed user=admin src_ip=192.0.2.9 time=2099-01-01T00:00:00Z')
    assert r['event_time'] == datetime(2026, 11, 29, 13, 0, 5, tzinfo=UTC)
    assert r['event_type_code'] == 'syslog_generic'


def test_header_future_time_is_flagged_not_trusted(env):
    r = P(env, '<38>2099-01-01T00:00:00Z db-01 sshd[5]: Failed password for root from 10.9.9.9 port 22 ssh2')
    assert r['event_type_code'] == 'ssh_auth_failed'
    assert r['extra']['time_skew_sec'] > skew_warn() and r['event_time'] == RECEIVED       # H2: 수신 시각으로
    assert r['extra']['claimed_time'] == '2099-01-01T00:00:00Z'


# ───────── ReDoS: 원문 길이 상한 크기에서 파싱이 빨리 끝나야 한다 ─────────

def _cases():
    L = Config.SYSLOG_MAX_MESSAGE_BYTES

    def fill(s):
        return (s * (L // len(s) + 1))[:L]
    return {
        'audit_prefix': fill('audit: '),
        'sudo_prefix': fill('sudo: a : '),
        'sudo_user': ('sudo: a : ' + 'USER=x ;' * 1000)[:L - 20] + ' COMMAND=y\nz',
        'sudo_both_nl': fill('sudo: a : USER=x ; COMMAND=y\n') + 'z',
        'fw_word': ('kernel: DROP IN= OUT= ' + 'A' * L)[:L],
        'fw_drop': ('kernel: DROP IN= OUT= ' + 'DROPx' * 2000)[:L],
        'group_prefix': fill('groupadd: '),
        'siren_long': ('siren: event=' + 'a' * L)[:L - 1] + '!',
        'siren_nl': fill('siren: event=a b\n') + 'z',
        'web_prefix': fill(': 1 a b [x] "GET '),
        'web_quote': fill(': 1 a b [x] "GET /" 403 '),
        'kv_unterm': 'siren: event=x ' + fill('a="\\a')[:L - 20],
        'hdr5424': '<1>1 - h p 1 m [' + ']' * (L - 20) + 'x',
        'ssh_prefix': fill(': Failed a for '),
        'ssh_full_nl': fill('sshd: Failed password for a from 1 port \n'),
        'colon_space': fill(': '),
        'kernel_prefix': fill('kernel: '),
        'auditop': fill('audit: op=add_rule key="'),
        'spaces': ' ' * L,
    }


@pytest.mark.parametrize('name', list(_cases()))
def test_redos_cases_finish_quickly(env, name):
    s = _cases()[name]
    # 헤더가 있는 형태와 없는 형태 모두
    for raw in (s, '<13>Nov 29 22:00:05 h ' + (s.split(':', 1)[0] if ':' in s[:40] else 'app') + ': ' + s[:Config.SYSLOG_MAX_MESSAGE_BYTES - 40]):
        t = time.perf_counter()
        try:
            P(env, raw)
        except engine.ParseFail:
            pass
        assert time.perf_counter() - t < 1.0, f'{name}: {time.perf_counter() - t:.2f}s'


# ───────── Q19 a: 파싱 규칙 정규식 실행 시간 제한 ─────────

def _rule(name, match, extract="(?P<x>,)"):
    rules, errors = engine.compile_rules([{"parse_rule_id": len(name), "name": name, "match_pattern": match,
                                           "extract_pattern": extract, "field_mapping": {},
                                           "event_type_code": "syslog_generic", "time_format": None}])
    assert errors == []
    return rules[0]


SLOW = r"(.*?,){20}z"   # regex 모듈에서도 100ms 를 넘는 패턴 (측정)


def _timed_parse(env, raw, rules):
    t0 = time.monotonic()
    with pytest.raises(engine.ParseFail) as f:
        engine.parse(raw, RECEIVED, rules, env[1], tz(), skew_warn(), regex_timeout=0.1)
    assert time.monotonic() - t0 < 1.5
    return f.value


def test_parse_match_timeout_falls_through_to_next_rule(env, caplog):
    f = _timed_parse(env, "," * 60, [_rule("slow", SLOW), _rule("next", ",")])
    assert f.rule is not None and f.rule.name == "next"          # 느린 규칙은 불일치 → 다음 규칙 시도
    assert "정규식 실행 시간 초과" in caplog.text


def test_parse_extract_timeout_is_parse_fail(env):
    f = _timed_parse(env, "," * 60, [_rule("slowx", ",", extract=SLOW)])
    assert f.code == "REGEX_TIMEOUT" and f.rule.name == "slowx"


@pytest.mark.parametrize("pattern,raw", [(r".*.*.*.*.*=", "x" * 1000), (r"(a|a?)+$", "a" * 30 + "!")])
def test_parse_backtracking_patterns_bounded(env, pattern, raw):
    _timed_parse(env, raw, [_rule("p", pattern, extract="(?P<x>zzz)")])

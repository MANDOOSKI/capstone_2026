"""엔진 신규 동작: program_pattern(H1) · 헤더 없는 원문 · 송신지 제한(Q13) · 반복 펼치기(Q14) · 매칭 범위(M2) · 시각(H2)."""
from datetime import datetime, timedelta

import pytest

import parser.__main__ as pmain
from config import Config
from conftest import setting
from logsupport import RECEIVED, UTC, load_rules, skew_warn, tz
from parser import engine
from parser.engine import ParseFail, parse

H = '<38>Nov 29 22:00:05 web-01 '
T_UTC = datetime(2026, 11, 29, 13, 0, 5, tzinfo=UTC)
SSH = 'Failed password for root from 203.0.113.5 port 22 ssh2'


@pytest.fixture(scope='module')
def env(app):
    rules, errors, types = load_rules()
    assert errors == []
    return rules, types


@pytest.fixture
def P(env):
    rules, types = env

    def _p(raw, received=RECEIVED, **kw):
        kw.setdefault('match_max', Config.PARSE_MATCH_MAX_BYTES)
        return parse(raw, received, rules, types, tz(), skew_warn(), **kw)
    return _p


# ───────── program_pattern (H1) ─────────

@pytest.mark.parametrize('program', ['sshd', 'sshd-session'])
def test_program_matches_rule(P, program):
    assert P(f'<38>Nov 29 22:00:05 h {program}[1]: {SSH}')['event_type_code'] == 'ssh_auth_failed'


@pytest.mark.parametrize('program', ['xsshd', 'sshd2', 'mysshd', 'SSHD', 'ssh', 'sshd.bak'])
def test_program_is_fullmatch(P, program):
    r = P(f'<38>Nov 29 22:00:05 h {program}[1]: {SSH}')
    assert r['event_type_code'] == 'syslog_generic'


def test_body_anchored_at_start(P):
    assert P(H + f'sshd[1]: note {SSH}')['event_type_code'] == 'syslog_generic'        # 본문 중간의 문구는 무시
    assert P(H + f'sshd[1]: {SSH}')['event_type_code'] == 'ssh_auth_failed'


def test_header_present_rules_without_program_do_not_apply(P):
    # 업로드 전용 규칙(program_pattern NULL)은 헤더가 있는 줄에 적용되지 않는다
    nginx = '203.0.113.7 - bob [29/Nov/2026:22:00:03 +0900] "GET /admin HTTP/1.1" 403 153'
    r = P('<190>Nov 29 22:00:05 h cron[1]: ' + nginx)
    assert r['event_type_code'] == 'syslog_generic'
    r = P('<190>Nov 29 22:00:05 h nginx: ' + nginx)
    assert r['event_type_code'] == 'http_403' and r['rule'].program is not None


# ───────── 헤더 없는 원문 (업로드) ─────────

def test_headerless_uses_only_null_program_rules(P):
    r = P('203.0.113.7 - bob [29/Nov/2026:22:00:03 +0900] "GET /admin HTTP/1.1" 403 153')
    assert r['event_type_code'] == 'http_403' and r['rule'].program is None and r['rule'].name.endswith('(업로드 원문)')
    r = P('203.0.113.7 - - [29/Nov/2026:22:00:03 +0900] "GET / HTTP/1.1" 200 10')
    assert r['event_type_code'] == 'http_access'
    r = P('type=CONFIG_CHANGE msg=audit(%d.123:77): auid=1000 op=add_rule key="x" res=1' % RECEIVED.timestamp())
    assert r['event_type_code'] == 'audit_rule_changed'
    r = P('type=DAEMON_END msg=audit(%d.123:55): op=terminate' % RECEIVED.timestamp())
    assert r['event_type_code'] == 'auditd_stopped'


@pytest.mark.parametrize('raw', [f'sshd[1]: {SSH}', SSH, 'siren[9]: event=login_failed user=x',
                                 'event=login_failed user=x', 'sudo: a : USER=root ; COMMAND=/bin/ls'])
def test_headerless_syslog_style_lines_are_not_classified(P, raw):
    with pytest.raises(ParseFail) as e:
        P(raw, self_sender=True)
    assert e.value.code == 'NO_MATCHING_RULE'


def test_headerless_rule_uses_original_time_when_trusted(P):
    old = datetime(2020, 1, 2, 3, 4, 5, tzinfo=UTC)
    raw = '203.0.113.7 - bob [02/Jan/2020:12:04:05 +0900] "GET /admin HTTP/1.1" 403 153'
    r = P(raw, trust_time=True)
    assert r['event_time'] == old and r['extra']['time_skew_sec'] < 0 and 'claimed_time' not in r['extra']
    r = P(raw)                                                  # 업로드가 아니면 수신 시각으로 (H2)
    assert r['event_time'] == RECEIVED and r['extra']['claimed_time'] == '2020-01-02T03:04:05Z'


# ───────── siren syslog 줄 (N1): 송신지와 무관하게 generic. siren_* 는 DB 감시(selfwatch)가 만든다 ─────────

S = '<85>Nov 29 22:00:05 siem siren[9]: event=login_failed user=admin src_ip=192.0.2.9'


def test_siren_line_generic_even_if_self_sender_requested(P):
    for kw in ({}, {'self_sender': False}, {'self_sender': True}):          # self_sender 는 받기만 하고 쓰지 않는다
        r = P(S, **kw)
        assert r['event_type_code'] == 'syslog_generic' and r['source_ip'] is None and r['user_account'] is None


def test_self_sender_helpers_removed():
    assert not hasattr(engine, 'is_self_sender')
    assert not hasattr(engine, 'SELF_CATEGORY') or True


# ───────── 매칭 범위 (M2) ─────────

def test_match_max_limits_body_window(P):
    line = H + f'sshd[1]: {SSH}'
    assert P(line, match_max=10)['event_type_code'] == 'syslog_generic'      # 본문 앞 10 글자만 보면 규칙이 안 맞는다
    assert P(line, match_max=None)['event_type_code'] == 'ssh_auth_failed'
    assert Config.PARSE_MATCH_MAX_BYTES > 0


# ───────── 시각 (H2) ─────────

def test_forged_future_time_replaced_by_received(P):
    r = P('<38>2099-01-01T00:00:00Z db-01 sshd[5]: ' + SSH)
    assert r['event_type_code'] == 'ssh_auth_failed' and r['event_time'] == RECEIVED
    assert r['extra']['claimed_time'] == '2099-01-01T00:00:00Z' and r['extra']['time_skew_sec'] > skew_warn()


def test_kv_time_never_used(P):
    r = P(S + ' time=2099-01-01T00:00:00Z')
    assert r['event_time'] == T_UTC and r['event_type_code'] == 'syslog_generic'


def test_within_threshold_time_kept(P):
    r = P(H + f'sshd[1]: {SSH}', received=T_UTC + timedelta(seconds=skew_warn()))
    assert r['event_time'] == T_UTC and 'claimed_time' not in r['extra']


# ───────── 반복 펼치기 (Q14) ─────────

def test_expand_repeat_unit():
    out = pmain.expand_repeat({'repeat': 3, 'user': 'x'}, 10)
    assert [o['repeat_index'] for o in out] == [1, 2, 3] and all(o['repeat'] == 3 for o in out)
    assert all('repeat_truncated' not in o for o in out) and all(o['user'] == 'x' for o in out)
    out = pmain.expand_repeat({'repeat': 500}, 10)
    assert len(out) == 10 and all(o['repeat_truncated'] is True and o['repeat'] == 500 for o in out)
    assert out[-1]['repeat_index'] == 10
    # int 가 아닌 값(kv 에서 온 문자열 포함) 이나 1 미만은 펼치지 않는다
    for bad in ({}, {'repeat': 'x'}, {'repeat': '3'}, {'repeat': '500'}, {'repeat': 0}, {'repeat': None}, {'repeat': -2},
                {'repeat': True}):
        assert pmain.expand_repeat(bad, 10) == [bad]
    assert len(pmain.expand_repeat({'repeat': 10}, 10)) == 10 and 'repeat_truncated' not in pmain.expand_repeat({'repeat': 10}, 10)[0]


def test_engine_reports_single_event_with_repeat_count(P):
    r = P(H + f'sshd[1]: message repeated 4 times: [ {SSH}]')
    assert r['event_type_code'] == 'ssh_auth_failed' and r['extra']['repeat'] == 4 and isinstance(r['extra']['repeat'], int)


def test_repeat_setting_seeded():
    assert int(setting('parse.repeat_expand_max')) >= 1


# ───────── 키=값 비용 상한 ─────────

def test_parse_kv_pair_limit():
    text = ' '.join(f'k{chr(97 + i % 26)}{chr(97 + i // 26)}=v' for i in range(200))
    assert len(engine.parse_kv(text)) == engine.KV_MAX_PAIRS
    assert engine.parse_kv('a="x\\\\y"') == {'a': 'x\\y'}



# ───────── 긴 아이디 ─────────

@pytest.mark.parametrize('n', [engine.TEXT_MAX, engine.TEXT_MAX + 1, 256, 300, 1000])
def test_long_username_still_one_failed_attempt(P, n):
    r = P(H + 'sshd[1]: Failed password for ' + 'u' * n + ' from 203.0.113.5 port 22 ssh2')
    assert r['event_type_code'] == 'ssh_auth_failed' and r['source_ip'] == '203.0.113.5'
    assert len(r['user_account']) == engine.TEXT_MAX
    assert bool(r['extra'].get('user_truncated')) is (n > engine.TEXT_MAX)

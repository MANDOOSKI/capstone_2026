"""파싱 엔진 순수 함수 (규칙은 siren_test 의 parse_rule 을 읽어 쓴다)."""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from logsupport import RECEIVED, UTC, load_rules, skew_warn, tz
from parser import engine
from parser.engine import ParseFail, parse, parse_header, parse_kv

H = '<38>Nov 29 22:00:05 web-01 '          # RFC3164 (PRI 있음), KST 22:00:05 = 13:00:05 UTC
T_UTC = datetime(2026, 11, 29, 13, 0, 5, tzinfo=UTC)


@pytest.fixture(scope='module')
def env(app):
    rules, errors, types = load_rules()
    assert errors == [], errors
    assert len(rules) >= 20
    return rules, types


@pytest.fixture
def P(env):
    rules, types = env

    def _p(raw, received=RECEIVED, zone=None, skew=None, **kw):
        return parse(raw, received, rules, types, zone or tz(), skew_warn() if skew is None else skew, **kw)
    return _p


def fail(P, raw, **kw):
    with pytest.raises(ParseFail) as e:
        P(raw, **kw)
    return e.value


# ───────── Syslog 헤더 ─────────

def test_header_rfc3164_with_and_without_pri():
    h = parse_header('<38>Nov  9 22:00:05 web-01 sshd[2211]: hello')
    assert (h['pri'], h['time'], h['host'], h['program'], h['pid']) == ('38', 'Nov  9 22:00:05', 'web-01', 'sshd', '2211')
    h = parse_header('Nov 29 22:00:05 web-01 sshd: hello')
    assert 'pri' not in h and h['program'] == 'sshd' and 'pid' not in h


def test_header_rfc5424_and_iso():
    h = parse_header('<165>1 2026-11-29T22:00:05.123+09:00 web-01 app 77 ID47 [x@1 a="b"] msg')
    assert (h['pri'], h['host'], h['program'], h['pid'], h['msgid']) == ('165', 'web-01', 'app', '77', 'ID47')
    assert h['time'].startswith('2026-11-29T22:00:05.123')
    h = parse_header('<34>1 - host - - - - msg')     # NILVALUE 는 생략
    assert h == {'pri': '34', 'host': 'host'}
    h = parse_header('2026-11-29T22:00:05Z web-01 sshd[9]: x')
    assert h['time'] == '2026-11-29T22:00:05Z' and h['program'] == 'sshd'


def test_header_none_for_non_syslog():
    assert parse_header('hello world') == {}
    assert parse_header('203.0.113.7 - - [29/Nov/2026:22:00:03 +0900] "GET / HTTP/1.1" 200 1') == {}


def test_event_time_from_header_formats(P):
    # RFC3164 : default_timezone(KST) 로 해석 -> UTC
    assert P(H + 'sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2')['event_time'] == T_UTC
    # PRI 없음
    assert P('Nov 29 22:00:05 web-01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2')['event_time'] == T_UTC
    # ISO + 시간대: 그 시간대를 따른다
    r = P('2026-11-29T13:00:05Z web-01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2')
    assert r['event_time'] == T_UTC
    r = P('<38>2026-11-29T22:00:05+09:00 web-01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2')
    assert r['event_time'] == T_UTC
    r = P('2026-11-29T08:00:05-05:00 web-01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2')
    assert r['event_time'] == T_UTC
    # RFC5424 (메시지에 규칙이 없으면 generic) - 시각은 헤더의 시간대를 따른다
    r = P('<38>1 2026-11-29T22:00:05.250+09:00 web-01 app 1 - - something happened')
    assert r['event_type_code'] == 'syslog_generic'
    assert r['event_time'] == T_UTC + timedelta(milliseconds=250)


def test_rfc3164_timezone_comes_from_setting_param(P):
    raw = H + 'sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2'
    assert P(raw, zone=ZoneInfo('UTC'), skew=10 ** 9)['event_time'] == datetime(2026, 11, 29, 22, 0, 5, tzinfo=UTC)
    assert P(raw, zone=ZoneInfo('America/New_York'), skew=10 ** 9)['event_time'] == \
        datetime(2026, 11, 30, 3, 0, 5, tzinfo=UTC)
    # 기준을 넘는 시각 차이는 수신 시각으로 대체 (H2). 업로드(trust_time) 는 원문 시각 유지
    r = P(raw, zone=ZoneInfo('UTC'))
    assert r['event_time'] == RECEIVED and r['extra']['claimed_time'] == '2026-11-29T22:00:05Z'
    assert P(raw, zone=ZoneInfo('UTC'), trust_time=True)['event_time'] == datetime(2026, 11, 29, 22, 0, 5, tzinfo=UTC)


# ───────── 연도 추론 ─────────

def test_year_inference_new_year_boundary(P):
    kst = ZoneInfo('Asia/Seoul')
    # 연초 수집, 로그는 작년 말
    recv = datetime(2026, 1, 1, 0, 0, 5, tzinfo=kst).astimezone(UTC)
    r = P('<38>Dec 31 23:59:58 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2', received=recv)
    assert r['event_time'] == datetime(2025, 12, 31, 23, 59, 58, tzinfo=kst).astimezone(UTC)
    # 연말 수집, 로그도 올해 연말
    recv = datetime(2026, 12, 31, 23, 59, 59, tzinfo=kst).astimezone(UTC)
    r = P('<38>Dec 31 23:59:58 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2', received=recv)
    assert r['event_time'] == datetime(2026, 12, 31, 23, 59, 58, tzinfo=kst).astimezone(UTC)


def test_year_inference_clock_ahead_at_year_end(P):
    # 연말에 수집됐는데 장비 시계가 수 초 앞서 'Jan 1' 로 찍힌 로그는 다음 해여야 한다
    kst = ZoneInfo('Asia/Seoul')
    recv = datetime(2026, 12, 31, 23, 59, 59, tzinfo=kst).astimezone(UTC)
    r = P('<38>Jan  1 00:00:30 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2', received=recv)
    assert r['event_time'] == datetime(2027, 1, 1, 0, 0, 30, tzinfo=kst).astimezone(UTC)


def test_year_inference_leap_day(P):
    kst = ZoneInfo('Asia/Seoul')
    recv = datetime(2028, 3, 1, 0, 0, 30, tzinfo=kst).astimezone(UTC)           # 2028 은 윤년
    r = P('<38>Feb 29 23:59:50 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2', received=recv)
    assert r['event_time'] == datetime(2028, 2, 29, 23, 59, 50, tzinfo=kst).astimezone(UTC)
    # 평년에 2월 29일은 없는 날짜: 가까운 윤년(2028)으로 해석되지만 시각 차가 커서 수신 시각 + claimed_time (H2)
    recv = datetime(2027, 3, 1, 0, 0, 30, tzinfo=kst).astimezone(UTC)
    r = P('<38>Feb 29 23:59:50 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2', received=recv)
    assert r['event_time'] == recv and 'time_skew_sec' in r['extra'] and r['extra']['claimed_time'].startswith('2028-02-29')


# ───────── 시각 차 · 시각 오류 ─────────

def test_time_skew_sign_and_threshold(P):
    raw = H + 'sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2'          # 이벤트 13:00:05
    assert 'time_skew_sec' not in P(raw)['extra']                                     # 차이 -5초
    recv = T_UTC + timedelta(seconds=skew_warn() + 1)
    r = P(raw, received=recv)
    assert r['extra']['time_skew_sec'] == -(skew_warn() + 1)                            # 이벤트가 이르면 음수
    assert r['event_time'] == recv and r['extra']['claimed_time'] == '2026-11-29T13:00:05Z'   # H2: 수신 시각으로 대체
    assert P(raw, received=recv, trust_time=True)['event_time'] == T_UTC                # 업로드는 원문 시각 유지
    recv = T_UTC - timedelta(seconds=skew_warn() + 7)
    r = P(raw, received=recv)
    assert r['extra']['time_skew_sec'] == skew_warn() + 7                               # 이벤트가 늦으면 양수
    assert r['event_time'] == recv
    # 경계: 정확히 기준값이면 기록하지 않음
    assert 'time_skew_sec' not in P(raw, received=T_UTC + timedelta(seconds=skew_warn()))['extra']
    assert P(raw, received=T_UTC + timedelta(seconds=skew_warn()), skew=skew_warn() - 1)['extra']['time_skew_sec'] == -skew_warn()


@pytest.mark.parametrize('raw', [
    '<38>Feb 30 22:00:05 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2',
    '<38>Nov 29 25:61:05 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2',
    '<38>1 2026-13-45T22:00:05Z h app 1 - - x',
])
def test_unparsable_time_is_time_format(P, raw):
    e = fail(P, raw)
    assert e.code == 'TIME_FORMAT' and e.reason.startswith('TIME_FORMAT: ')


def test_epoch_time_rule(P):
    near = datetime.fromtimestamp(1795000000.5, UTC) + timedelta(seconds=3)
    r = P('type=DAEMON_END msg=audit(1795000000.500:55): op=terminate auid=0', received=near)     # 헤더 없는 원문(업로드용 규칙)
    assert r['event_type_code'] == 'auditd_stopped'
    assert r['event_time'] == datetime.fromtimestamp(1795000000.5, UTC)
    assert r['host_name'] is None                        # 헤더 없는 원문


# ───────── SSH (Q10: 1회 시도 = 1건) ─────────

def test_ssh_failed_password(P):
    r = P(H + 'sshd[2211]: Failed password for invalid user admin from 203.0.113.47 port 52331 ssh2')
    assert r['event_type_code'] == 'ssh_auth_failed' and r['log_type_code'] == 'AUTH'
    assert (r['user_account'], r['source_ip'], r['host_name']) == ('admin', '203.0.113.47', 'web-01')
    assert r['extra']['invalid_user'] == 'invalid user' and r['extra']['src_port'] == '52331'
    assert r['extra']['program'] == 'sshd' and r['extra']['pid'] == '2211' and r['extra']['auth_method'] == 'password'
    assert r['rule'].name.startswith('sshd 인증 실패')


@pytest.mark.parametrize('method', ['password', 'publickey', 'none', 'keyboard-interactive/pam'])
def test_ssh_failed_methods(P, method):
    r = P(H + f'sshd[1]: Failed {method} for root from 2001:db8::5 port 22 ssh2')
    assert r['event_type_code'] == 'ssh_auth_failed' and r['source_ip'] == '2001:db8::5'
    assert r['extra']['auth_method'] == method


def test_ssh_invalid_user_line_is_separate_event(P):
    r = P(H + 'sshd[2211]: Invalid user oracle from 203.0.113.47 port 52331')
    assert r['event_type_code'] == 'ssh_invalid_user'
    assert (r['user_account'], r['source_ip']) == ('oracle', '203.0.113.47')
    r = P(H + 'sshd[2211]: Invalid user oracle from 203.0.113.47')          # 포트 없는 변형
    assert r['event_type_code'] == 'ssh_invalid_user'


def test_ssh_pam_line_is_separate_event(P):
    r = P(H + 'sshd[3]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= '
              'rhost=203.0.113.9  user=root')
    assert r['event_type_code'] == 'pam_auth_failure'
    assert (r['source_ip'], r['user_account']) == ('203.0.113.9', 'root')
    r = P(H + 'sshd[3]: pam_sss(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.2')
    assert r['event_type_code'] == 'pam_auth_failure' and r['user_account'] is None


def test_ssh_message_repeated_is_one_event_with_repeat(P):
    r = P(H + 'sshd[1]: message repeated 3 times: [ Failed password for root from 203.0.113.5 port 22 ssh2]')
    assert r['event_type_code'] == 'ssh_auth_failed' and str(r['extra']['repeat']) == '3'
    assert r['source_ip'] == '203.0.113.5'
    assert 'repeat' not in P(H + 'sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2')['extra']


def test_ssh_accepted(P):
    r = P(H + 'sshd[9]: Accepted publickey for ubuntu from 203.0.113.8 port 4000 ssh2: RSA SHA256:abc')
    assert r['event_type_code'] == 'ssh_login_success' and r['user_account'] == 'ubuntu'
    assert r['extra']['auth_method'] == 'publickey'


def test_ssh_session_program_name_variants(P):
    r = P('<38>Nov 29 22:00:05 rhel9 sshd-session[44]: Failed password for root from 1.2.3.4 port 22 ssh2')
    assert r['event_type_code'] == 'ssh_auth_failed'


# ───────── 시스템 · 계정 ─────────

def test_sudo_exec(P):
    r = P(H + 'sudo[100]:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update')
    assert r['event_type_code'] == 'sudo_exec' and r['user_account'] == 'alice'
    assert r['extra']['USER'] == 'root' and r['extra']['COMMAND'] == '/usr/bin/apt update'


@pytest.mark.parametrize('line', [
    'sudo[100]:   alice : TTY=pts/0 ; COMMAND=/bin/ls',
    'sudo[100]:   alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls',
    'sudo[100]:   alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls',
])
def test_sudo_failures_and_incomplete_lines_are_not_sudo_exec(P, line):      # M2: 필드 순서 고정 선형 패턴
    r = P(H + line)
    assert r['event_type_code'] == 'syslog_generic' and r['user_account'] is None


@pytest.mark.parametrize('msg,etype,user', [
    ("useradd[55]: new user: name=bob, UID=1002, GID=1002, home=/home/bob, shell=/bin/bash", 'user_created', 'bob'),
    ("userdel[5]: delete user 'bob'", 'user_deleted', 'bob'),
    ("usermod[6]: add 'bob' to group 'sudo'", 'group_changed', 'bob'),
    ("usermod[6]: add 'bob' to shadow group 'sudo'", 'group_changed', 'bob'),
    ("usermod[6]: delete 'bob' from group 'sudo'", 'group_changed', 'bob'),
    ("usermod[7]: change user 'bob' password", 'usermod', 'bob'),
    ("usermod[7]: lock user 'bob' password", 'usermod', 'bob'),
    ("gpasswd[10]: user bob added by root to group sudo", 'group_changed', 'bob'),
    ("passwd[11]: pam_unix(passwd:chauthtok): password changed for bob", 'password_changed', 'bob'),
    ("chpasswd[12]: pam_unix(chpasswd:chauthtok): password changed for bob", 'password_changed', 'bob'),
])
def test_account_rules(P, msg, etype, user):
    r = P(H + msg)
    assert r['event_type_code'] == etype and r['user_account'] == user
    assert r['log_type_code'] == 'SYSTEM'


def test_group_commands(P):
    r = P(H + 'groupadd[8]: group added to /etc/group: name=devs, GID=1003')
    assert r['event_type_code'] == 'group_changed' and r['extra']['group'] == 'devs'
    r = P(H + "groupdel[9]: group 'devs' removed from /etc/group")
    assert r['event_type_code'] == 'group_changed' and r['extra']['group'] == 'devs'


def test_gpasswd_group_in_extra(P):
    r = P(H + 'gpasswd[10]: user bob added by root to group sudo')
    assert r['extra']['group'] == 'sudo' and r['extra']['action'] == 'added'


def test_auditd_rules(P):
    r = P(H + 'auditd[1]: The audit daemon is exiting.')
    assert r['event_type_code'] == 'auditd_stopped'
    r = P(H + 'systemd[1]: Stopped auditd.service.')
    assert r['event_type_code'] == 'auditd_stopped'
    r = P('type=CONFIG_CHANGE msg=audit(1795000000.123:77): auid=1000 op=add_rule key="siren" list=4 res=1')
    assert r['event_type_code'] == 'audit_rule_changed' and r['extra']['op'] == 'add_rule' and r['extra']['key'] == 'siren'
    r = P(H + 'auditd[1]: op=remove_rule key=ssh')
    assert r['event_type_code'] == 'audit_rule_changed' and r['extra']['op'] == 'remove_rule'


# ───────── 방화벽 · 웹 ─────────

UFW = ('<4>Nov 29 22:00:05 h kernel: [ 123.456] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.5 DST=10.0.0.2 LEN=60 '
       'TTL=50 PROTO=TCP SPT=4444 DPT=22 WINDOW=1')


def test_ufw_block_log_type_follows_event_type(P):
    r = P(UFW)
    assert r['event_type_code'] == 'fw_blocked' and r['log_type_code'] == 'NETWORK'       # AUTH 대상이어도 NETWORK
    assert (r['source_ip'], r['dest_ip'], r['dest_port']) == ('203.0.113.5', '10.0.0.2', 22)
    assert r['extra']['proto'] == 'TCP' and r['extra']['in_if'] == 'eth0'


def test_firewalld_reject(P):
    r = P('<4>Nov 29 22:00:05 h kernel: FINAL_REJECT: IN=eth0 OUT= MAC= SRC=198.51.100.3 DST=10.0.0.9 LEN=40 '
          'PROTO=UDP SPT=1 DPT=53')
    assert r['event_type_code'] == 'fw_blocked' and r['dest_port'] == 53


def test_fw_port_out_of_range_goes_to_extra(P):
    r = P(UFW.replace('DPT=22', 'DPT=99999'))
    assert r['dest_port'] is None and r['extra']['dst_port'] == '99999'


NGX = '203.0.113.7 - bob [29/Nov/2026:22:00:03 +0900] "GET /admin HTTP/1.1" {} 153 "-" "curl/8.0"'


@pytest.mark.parametrize('prefix', ['', '<190>Nov 29 22:00:05 web nginx: '], ids=['no-header', 'with-header'])
def test_web_403_and_other(P, prefix):
    r = P(prefix + NGX.format(403))
    assert r['event_type_code'] == 'http_403' and r['log_type_code'] == 'WEB'
    assert (r['source_ip'], r['user_account']) == ('203.0.113.7', 'bob')
    assert r['event_time'] == datetime(2026, 11, 29, 13, 0, 3, tzinfo=UTC)
    assert r['extra']['path'] == '/admin' and r['extra']['status'] == '403'
    assert r['host_name'] == ('web' if prefix else None)
    r = P(prefix + NGX.format(200))
    assert r['event_type_code'] == 'http_access'
    r = P(prefix + NGX.format(404))
    assert r['event_type_code'] == 'http_access'


def test_web_log_without_referer_fields(P):
    r = P('198.51.100.1 - - [29/Nov/2026:22:00:03 +0900] "GET / HTTP/1.1" 403 12')
    assert r['event_type_code'] == 'http_403' and r['user_account'] is None


# ───────── SIEM 자체 기록 (siren): syslog 로 들어온 줄은 출처와 무관하게 일반 Syslog (N1) ─────────

S = '<85>Nov 29 22:00:05 siem siren[99]: '


@pytest.mark.parametrize('event', ['login_success', 'login_failed', 'account_locked', 'logout', 'admin_action', 'weird'])
@pytest.mark.parametrize('self_sender', [True, False])
def test_siren_syslog_lines_are_generic(P, event, self_sender):
    r = P(S + f'event={event} user=admin src_ip=192.0.2.9 reason=BAD_PASSWORD', self_sender=self_sender)
    assert r['event_type_code'] == 'syslog_generic' and r['log_type_code'] == 'SYSTEM'
    assert r['user_account'] is None and r['source_ip'] is None
    assert not r['event_type_code'].startswith('siren_')


def test_siren_category_rules_inactive_or_skipped(env):
    rules, _ = env
    assert not [r for r in rules if r.category == 'SIEM_AUDIT' and r.event_type_code is None]


def test_parse_kv_unit():
    assert parse_kv('event=a user=bob s="x \\"y\\" z" e=') == {'event': 'a', 'user': 'bob', 's': 'x "y" z', 'e': ''}
    assert parse_kv('') == {} and parse_kv(None) == {}


# ───────── 기본 규칙 · 실패 코드 · 필드 검증 ─────────

def test_generic_fallback_and_log_type(P):
    r = P('<13>Nov 29 22:00:05 h cron[1]: (root) CMD (run-parts /etc/cron.hourly)')
    assert r['event_type_code'] == 'syslog_generic' and r['log_type_code'] == 'SYSTEM'
    assert r['host_name'] == 'h' and r['extra']['program'] == 'cron'


@pytest.mark.parametrize('raw', ['hello world', '', 'GET / HTTP/1.1', '{"json": true}', 'Nov 29 22:00:05'])
def test_not_syslog_is_no_matching_rule(P, raw):
    e = fail(P, raw)
    assert e.code == 'NO_MATCHING_RULE' and e.reason.startswith('NO_MATCHING_RULE: ') and e.rule is None


def test_fail_reason_format_and_length():
    e = ParseFail('MISSING_FIELD', 'x' * 500)
    assert len(e.reason) == engine.REASON_MAX and e.reason.startswith('MISSING_FIELD: ')


def test_invalid_ip_goes_to_extra_and_mapped_ipv4_normalized(P):
    r = P(H + 'sshd[3]: pam_unix(sshd:auth): authentication failure; logname= rhost=evil.example.com user=root')
    assert r['source_ip'] is None and r['extra']['src_ip'] == 'evil.example.com'
    r = P(H + 'sshd[1]: Failed password for root from ::ffff:1.2.3.4 port 22 ssh2')
    assert r['source_ip'] == '1.2.3.4'


def test_long_host_truncated_and_user_at_limit(P):
    r = P('<38>Nov 29 22:00:05 ' + 'h' * 200 + ' sshd[1]: Failed password for ' + 'u' * engine.TEXT_MAX +
          ' from 1.2.3.4 port 22 ssh2')
    assert len(r['user_account']) == engine.TEXT_MAX
    assert len(r['host_name']) == engine.TEXT_MAX


def test_overlong_username_attempt_still_classified(P):
    # 아이디가 열 길이(100)를 넘는 로그인 시도(공격자가 일부러 만들 수 있음)도 인증 실패 1건으로 잡혀야 한다.
    # 수정 전에는 {0,N} 상한 때문에 MISSING_FIELD 가 되어 탐지에서 빠진다.
    r = P(H + 'sshd[1]: Failed password for ' + 'u' * (engine.TEXT_MAX + 50) + ' from 1.2.3.4 port 22 ssh2')
    assert r['event_type_code'] == 'ssh_auth_failed' and r['source_ip'] == '1.2.3.4'
    assert len(r['user_account']) == engine.TEXT_MAX and r['extra'].get('user_truncated') is True


def test_rule_priority_first_match_wins(P):
    # Invalid user(11) 는 Failed password(10) 보다 뒤, 그러나 서로 다른 줄이라 섞이지 않는다
    assert P(H + 'sshd[1]: Invalid user x from 1.2.3.4 port 1')['event_type_code'] == 'ssh_invalid_user'
    assert P(H + 'sshd[1]: Failed password for invalid user x from 1.2.3.4 port 1 ssh2')['event_type_code'] == 'ssh_auth_failed'


# ───────── 규칙 컴파일 ─────────

def _row(**kw):
    base = {'parse_rule_id': 1, 'name': 'r', 'match_pattern': 'a', 'extract_pattern': '(?P<user>a)',
            'field_mapping': {'user': 'user_account'}, 'event_type_code': 'syslog_generic', 'time_format': None}
    return base | kw


def test_compile_rules_skips_bad_rules():
    rows = [_row(parse_rule_id=1, name='ok'),
            _row(parse_rule_id=2, name='badre', match_pattern='(unclosed'),
            _row(parse_rule_id=3, name='badmap', field_mapping={'user': 'password'}),
            _row(parse_rule_id=4, name='ok2')]
    rules, errors = engine.compile_rules(rows)
    assert [r.name for r in rules] == ['ok', 'ok2']
    assert sorted(n for n, _ in errors) == ['badmap', 'badre']


def test_unknown_event_type_is_bad_event_type():
    rules, _ = engine.compile_rules([_row(event_type_code='no_such_type', program_pattern='p')])
    with pytest.raises(ParseFail) as e:
        parse('<1>Nov 29 22:00:05 h p: a', RECEIVED, rules, {'syslog_generic': 'SYSTEM'}, tz(), 300)
    assert e.value.code == 'BAD_EVENT_TYPE'


def test_missing_time_is_time_format():
    rules, _ = engine.compile_rules([_row()])
    with pytest.raises(ParseFail) as e:
        parse('a', RECEIVED, rules, {'syslog_generic': 'SYSTEM'}, tz(), 300)      # 헤더도 time 그룹도 없음
    assert e.value.code == 'TIME_FORMAT'


def test_rule_without_header_time_uses_group_time_with_format():
    rules, _ = engine.compile_rules([_row(match_pattern='x', extract_pattern=r'x (?P<time>\d{8}) (?P<user>\w+)',
                                          time_format='%Y%m%d')])
    r = parse('x 20261129 bob', RECEIVED, rules, {'syslog_generic': 'SYSTEM'}, tz(), 10 ** 9)
    assert r['event_time'] == datetime(2026, 11, 29, tzinfo=ZoneInfo('Asia/Seoul')).astimezone(timezone.utc)

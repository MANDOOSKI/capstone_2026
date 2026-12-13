"""16 SQL: OPNsense · pfSense filterlog 차단 줄 파싱 규칙 · 탐지 규칙 시드."""
import pytest

from logsupport import RECEIVED, load_rules, skew_warn, tz
from parser.engine import ParseFail, parse

H = '<134>Dec 14 10:00:05 fw-ext filterlog[4321]: '
H5424 = '<134>1 2026-12-14T10:00:05+09:00 fw-ext.local filterlog 4321 - [meta sequenceId="7"] '
LABEL = 'fae559338f65e11c53669fc3642c93c2'
TCP4 = f'96,,,{LABEL},vtnet0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.0.0.66,172.16.10.10,51234,22,0,S,1234567890,,64240,,mss'


@pytest.fixture(scope='module')
def P(app):
    rules, errors, types = load_rules()
    assert errors == [], errors

    def _p(body, head=H):
        return parse(head + body, RECEIVED, rules, types, tz(), skew_warn())
    return _p


def test_tcp_block_ipv4(P):
    r = P(TCP4)
    assert (r['event_type_code'], r['log_type_code']) == ('fw_blocked', 'NETWORK')
    assert (r['source_ip'], r['dest_ip'], r['dest_port']) == ('10.0.0.66', '172.16.10.10', 22)
    e = r['extra']
    assert (e['rule_no'], e['rule_label'], e['in_if'], e['fw_action'], e['direction'], e['proto'], e['src_port']) == (
        '96', LABEL, 'vtnet0', 'block', 'in', 'tcp', '51234')


def test_rfc5424_header(P):
    assert P(TCP4, head=H5424)['dest_port'] == 22


def test_udp_reject_and_icmp_without_port(P):
    r = P('5,,,lbl,vtnet1,match,reject,out,4,0x0,,64,1,0,none,17,udp,76,172.16.10.10,8.8.8.8,40000,53,56')
    assert (r['extra']['fw_action'], r['dest_port']) == ('reject', 53)
    r = P('7,,,lbl,vtnet0,match,block,in,4,0x0,,64,0,0,none,1,icmp,84,10.0.0.66,172.16.10.1,request,12,1')
    assert r['event_type_code'] == 'fw_blocked' and r['dest_port'] is None and 'src_port' not in r['extra']


def test_ipv6(P):
    r = P('97,,,lbl,vtnet0,match,block,in,6,0x00,0x00000,64,tcp,6,40,2001:db8::66,2001:db8:1::10,51234,443,0,S,1,,64800,,')
    assert (r['source_ip'], r['dest_ip'], r['dest_port']) == ('2001:db8::66', '2001:db8:1::10', 443)


def test_pass_and_other_program_fall_back(P):
    assert P(TCP4.replace(',block,', ',pass,'))['event_type_code'] == 'syslog_generic'
    assert P(TCP4, head=H.replace('filterlog', 'sshd'))['event_type_code'] == 'syslog_generic'


def test_broken_block_line_is_missing_field(P):
    with pytest.raises(ParseFail) as e:
        P('96,,,lbl,vtnet0,match,block,in,4,garbage')
    assert e.value.code == 'MISSING_FIELD'


def test_detection_rules_seeded(db):
    rows = {r['name']: r for r in db.execute(
        "SELECT name, detect_method, event_type_code, condition_expr, threshold_count, time_window_sec "
        "FROM detection_rule WHERE name IN ('방화벽 차단 반복', '관리 포트 접근 차단') AND deleted_at IS NULL")}
    assert (rows['방화벽 차단 반복']['threshold_count'], rows['방화벽 차단 반복']['time_window_sec']) == (30, 60)
    assert rows['관리 포트 접근 차단']['condition_expr']['all'][0]['field'] == 'dest_port'
    assert {r['event_type_code'] for r in rows.values()} == {'fw_blocked'}

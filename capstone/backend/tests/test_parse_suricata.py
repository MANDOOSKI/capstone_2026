"""15 SQL: Suricata 경보 파싱 규칙 · 이벤트 유형 · 탐지 규칙 시드 (실제 경보 줄 기준)."""
import pytest

from logsupport import RECEIVED, load_rules, skew_warn, tz
from parser.engine import ParseFail, parse

H = '<173>Nov 29 22:00:05 ips suricata[13478]: '


@pytest.fixture(scope='module')
def P(app):
    rules, errors, types = load_rules()
    assert errors == [], errors

    def _p(body, head=H):
        return parse(head + body, RECEIVED, rules, types, tz(), skew_warn())
    return _p


def test_real_alert_line(P):
    r = P('[1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted Information Leak] [Priority: 2] '
          '{TCP} 192.168.99.1:56037 -> 192.168.99.20:22')
    assert (r['event_type_code'], r['log_type_code']) == ('ids_alert', 'NETWORK')
    assert (r['source_ip'], r['dest_ip'], r['dest_port']) == ('192.168.99.1', '192.168.99.20', 22)
    e = r['extra']
    assert (e['sid'], e['ids_priority'], e['proto'], e['src_port']) == ('2001219', '2', 'TCP', '56037')
    assert (e['signature'], e['classification']) == ('ET SCAN Potential SSH Scan', 'Attempted Information Leak')


def test_icmp_without_port_or_classification(P):
    r = P('[1:2100384:5] GPL ICMP_INFO PING [Priority: 3] {ICMP} 192.168.99.10 -> 192.168.99.20')
    assert r['dest_port'] is None and r['dest_ip'] == '192.168.99.20' and 'classification' not in r['extra']


def test_ipv6(P):
    r = P('[1:1:1] T6 [Classification: x] [Priority: 3] {TCP} 2001:db8::1:443 -> 2001:db8::2:51000')
    assert r['source_ip'] == '2001:db8::1' and r['dest_port'] == 51000


def test_other_program_and_status_lines_fall_back(P):
    assert P('[1:1:1] x [Priority: 1] {TCP} 1.1.1.1:1 -> 2.2.2.2:2',
             head=H.replace('suricata', 'sshd'))['event_type_code'] == 'syslog_generic'
    assert P('This is Suricata version 6.0.4 RELEASE')['event_type_code'] == 'syslog_generic'


def test_broken_alert_is_missing_field(P):
    with pytest.raises(ParseFail) as e:
        P('[1:1:1] no priority here')
    assert e.value.code == 'MISSING_FIELD'


def test_detection_rules_seeded(db):
    rows = {r['name']: r for r in db.execute(
        "SELECT name, detect_method, event_type_code, condition_expr, threshold_count FROM detection_rule "
        "WHERE name IN ('IDS 고위험 경보', 'IDS 경보 반복') AND deleted_at IS NULL")}
    assert rows['IDS 고위험 경보']['condition_expr']['all'][0] == {
        'field': 'extra.ids_priority', 'op': 'in', 'value': ['1', '2']}
    assert rows['IDS 경보 반복']['detect_method'] == 'THRESHOLD' and rows['IDS 경보 반복']['threshold_count'] == 10
    assert {r['event_type_code'] for r in rows.values()} == {'ids_alert'}

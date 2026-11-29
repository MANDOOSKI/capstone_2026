"""REST 수집 대상 주소 정책 (SSRF 방지). flask 에 의존하지 않아 웹(routes)에서도 import 할 수 있다.

내부 주소(loopback · private · link-local · reserved · multicast · unspecified)는 차단하고,
REST_ALLOWED_PRIVATE(.env) 허용 목록에 있는 것만 예외로 허용한다.

  entries, errors = parse_allowlist(config_value('REST_ALLOWED_PRIVATE'))
  ok, reason = ip_allowed('127.0.0.1', 18080, entries)            # 순수 판정 (DNS 없음)
  ok, reason, ips = check_address('logs.example.com', 443, entries)  # DNS 해석 후 모든 IP 판정
"""
import ipaddress
import socket


class BlockedAddress(Exception):
    """정책상 연결할 수 없는 주소. str(e) 는 사람이 읽을 이유(해석된 IP 포함)."""


def _ip(value):
    """문자열 · ip_address → ip_address. IPv4-mapped IPv6 와 IPv6 zone(%eth0)은 정규화."""
    a = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) \
        else ipaddress.ip_address(str(value).split('%')[0])
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a


def parse_allowlist(text):
    """'127.0.0.1:18080, 10.20.0.0/16, [::1]:18080' → (항목 목록, 잘못된 항목 문자열 목록).

    항목: ('net', ip_network) — 포트 무관 / ('hostport', ip_address, port).
    """
    entries, errors = [], []
    for raw in (text or '').split(','):
        item = raw.strip()
        if not item:
            continue
        try:
            if '/' in item:
                entries.append(('net', ipaddress.ip_network(item, strict=False)))
                continue
            if item.startswith('['):
                host, sep, port = item[1:].partition(']:')
                if not sep:
                    raise ValueError
            else:
                host, sep, port = item.rpartition(':')
                if not sep or ':' in host:  # IPv6 는 [주소]:포트 형식만
                    raise ValueError
            port = int(port)
            if not 0 < port < 65536:
                raise ValueError
            entries.append(('hostport', _ip(host), port))
        except ValueError:
            errors.append(item)
    return entries, errors


def is_internal(ip):
    a = _ip(ip)
    return (a.is_loopback or a.is_private or a.is_link_local or a.is_reserved
            or a.is_multicast or a.is_unspecified)


def ip_allowed(ip, port, entries):
    """(허용 여부, 이유). 이유는 차단일 때만 문자열. ip 는 문자열 또는 ip_address."""
    try:
        a = _ip(ip)
    except ValueError:
        return False, f'IP 형식 오류: {ip}'
    if not is_internal(a):
        return True, None
    for e in entries:
        if e[0] == 'net' and a.version == e[1].version and a in e[1]:
            return True, None
        if e[0] == 'hostport' and a == e[1] and port == e[2]:
            return True, None
    return False, f'내부 주소 {a} (포트 {port}) 는 허용 목록(REST_ALLOWED_PRIVATE)에 없습니다.'


def resolve_checked(host, port, entries):
    """host 를 getaddrinfo 로 해석해 모든 IP 를 판정. 모두 허용이면 IP 목록(연결은 [0]), 하나라도 차단이면 BlockedAddress.

    해석 실패는 socket.gaierror(OSError) 그대로.
    """
    ips = []
    for *_, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = str(_ip(sockaddr[0]))
        if ip not in ips:
            ips.append(ip)
    for ip in ips:
        ok, reason = ip_allowed(ip, port, entries)
        if not ok:
            raise BlockedAddress(f'{host} → {", ".join(ips)}: {reason}')
    return ips


def check_address(host, port, entries):
    """(허용 여부, 이유, 해석된 IP 목록). 웹의 api_url 검증용. DNS 해석 실패도 (False, 이유, [])."""
    try:
        return True, None, resolve_checked(host, port, entries)
    except BlockedAddress as e:
        return False, str(e), []
    except OSError as e:
        return False, f'주소 해석 실패: {host} ({e})', []

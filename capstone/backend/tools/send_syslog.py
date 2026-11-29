"""테스트용 Syslog 송신 도구.

  .venv/bin/python tools/send_syslog.py --host 127.0.0.1 --port 5514 --proto udp --count 5
  .venv/bin/python tools/send_syslog.py --proto tcp --octet --message '<13>Nov 29 10:00:00 web-01 app: hello'

--message 의 {n} 은 1부터 세는 순번으로 바뀐다 (같은 원문은 수집기가 중복으로 거르므로).
"""
import argparse
import socket
import time

DEFAULT_MESSAGE = ('<38>{ts} web-01 sshd[2211]: Failed password for invalid user admin '
                   'from 203.0.113.47 port 5{n:04d} ssh2')


def main():
    p = argparse.ArgumentParser(description='Syslog 테스트 메시지 송신')
    p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--port', type=int, default=5514)
    p.add_argument('--proto', choices=('udp', 'tcp'), default='udp')
    p.add_argument('--count', type=int, default=1)
    p.add_argument('--message', default=DEFAULT_MESSAGE, help='{n}: 순번, {ts}: RFC3164 시각')
    p.add_argument('--octet', action='store_true', help='TCP octet-counting(RFC6587) 프레이밍. 기본은 줄바꿈 구분')
    a = p.parse_args()

    ts = time.strftime('%b %e %H:%M:%S')
    msgs = [a.message.format(n=i, ts=ts).encode('utf-8') for i in range(1, a.count + 1)]
    if a.proto == 'udp':
        with socket.socket(socket.AF_INET6 if ':' in a.host else socket.AF_INET, socket.SOCK_DGRAM) as s:
            for m in msgs:
                s.sendto(m, (a.host, a.port))
    else:
        with socket.create_connection((a.host, a.port)) as s:
            s.sendall(b''.join(b'%d %s' % (len(m), m) if a.octet else m + b'\n' for m in msgs))
    print(f'{a.proto.upper()} {a.host}:{a.port} 로 {len(msgs)}건 전송')


if __name__ == '__main__':
    main()

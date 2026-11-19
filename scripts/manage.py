"""Ubuntu 개발·시연 서버를 실행하고 소유한 프로세스 그룹만 종료합니다."""
import argparse
import fcntl
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / '.run'
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def identity(pid):
    try:
        # comm 필드에는 공백이나 괄호가 포함될 수 있습니다.
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return None if fields[0] == 'Z' else fields[19]
    except (FileNotFoundError, ProcessLookupError):
        return None


def owned(record):
    return record['started'] is not None and record['boot'] == BOOT and identity(record['pid']) == record['started']


def terminate(record):
    if not owned(record):
        return
    pid = record['pid']
    if os.getpgid(pid) != pid:
        raise RuntimeError('프로세스 그룹이 달라 종료를 중단했습니다.')
    os.killpg(pid, signal.SIGTERM)
    for _ in range(50):
        if not owned(record):
            break
        time.sleep(0.1)
    # 리더 종료 후에도 남은 자식이 있으면 같은 그룹을 정리합니다.
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def read_record(name):
    path = RUNTIME / f'{name}.json'
    return json.loads(path.read_text()) if path.exists() else None


def network_addresses():
    try:
        result = subprocess.run(['hostname', '-I'], capture_output=True, text=True, check=True, timeout=3)
        addresses = {ipaddress.ip_address(value) for value in result.stdout.split()}
        return sorted(str(value) for value in addresses if value.version == 4 and not value.is_loopback and not value.is_unspecified)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def launch(name, command, cwd, environment):
    with (RUNTIME / f'{name}.log').open('ab') as log:
        process = subprocess.Popen(command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    record = {'pid': process.pid, 'started': identity(process.pid), 'boot': BOOT}
    (RUNTIME / f'{name}.json').write_text(json.dumps(record))
    return record


def wait_ready(record, url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if not owned(record):
            raise RuntimeError('서버가 시작 중 종료되었습니다. .run의 로그를 확인하세요.')
        try:
            with opener.open(url, timeout=1) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.3)
    raise RuntimeError('서버 준비 확인 시간이 초과되었습니다. .run의 로그를 확인하세요.')


def start(args):
    for name in ('backend', 'frontend'):
        record = read_record(name)
        if record and owned(record):
            raise RuntimeError('이 스크립트로 실행한 서버가 있습니다. ./stop.sh 후 다시 실행하세요.')
    if not (ROOT / '.env').is_file():
        raise RuntimeError('.env가 없습니다. .env.example을 참고해 DB 설정을 준비하세요.')
    for package in ('flask', 'psycopg', 'dotenv', 'bcrypt'):
        if importlib.util.find_spec(package) is None:
            raise RuntimeError(f'백엔드 의존성 누락: {package}. 자동 설치하지 않았습니다.')
    node = shutil.which('node')
    vite = ROOT / 'frontend/node_modules/vite/bin/vite.js'
    if not node or not vite.is_file():
        raise RuntimeError('Node.js 또는 frontend 의존성이 없습니다. 설치를 먼저 완료하세요.')
    from dotenv import load_dotenv
    load_dotenv(ROOT / '.env')
    backend_port = args.backend_port or int(os.getenv('BACKEND_PORT', '5000'))
    if not 1 <= backend_port <= 65535 or backend_port == args.frontend_port:
        raise RuntimeError('백엔드·프론트 포트는 서로 다른 1~65535 값이어야 합니다.')
    # 기존 사용자 서버를 종료하지 않고, 충돌하면 실행 전에 중단합니다.
    for host, port in (('127.0.0.1', backend_port), (args.host, args.frontend_port)):
        with socket.socket() as probe:
            try:
                probe.bind((host, port))
            except OSError:
                raise RuntimeError(f'{host}:{port}를 사용할 수 없습니다. 다른 포트를 지정하세요.') from None
    environment = dict(os.environ, BACKEND_PORT=str(backend_port), SIEM_BACKEND_PORT=str(backend_port))
    created = []
    try:
        backend = launch('backend', [sys.executable, str(ROOT / 'backend/app.py')], ROOT, environment)
        created.append(('backend', backend))
        wait_ready(backend, f'http://127.0.0.1:{backend_port}/api/health')
        frontend = launch('frontend', [node, str(vite), '--host', args.host, '--port', str(args.frontend_port), '--strictPort'], ROOT / 'frontend', environment)
        created.append(('frontend', frontend))
        address = '127.0.0.1' if args.host == '0.0.0.0' else args.host
        wait_ready(frontend, f'http://{address}:{args.frontend_port}/api/health')
        print('실행 완료')
        print(f'로컬 주소: http://127.0.0.1:{args.frontend_port}/')
        if args.host == '0.0.0.0':
            addresses = network_addresses()
            for network_address in addresses:
                print(f'네트워크 주소: http://{network_address}:{args.frontend_port}/')
            if not addresses:
                print(f'네트워크 주소: http://서버IP:{args.frontend_port}/ (IP 자동 확인 불가)')
        print(f'로그: {RUNTIME}/backend.log, frontend.log\n종료: ./stop.sh')
    except BaseException:
        for name, record in reversed(created):
            terminate(record)
            (RUNTIME / f'{name}.json').unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='action', required=True)
    start_parser = subparsers.add_parser('start', help='Flask와 Vite 실행')
    start_parser.add_argument('--host', choices=['127.0.0.1', '0.0.0.0'], default='0.0.0.0')
    start_parser.add_argument('--frontend-port', type=int, choices=range(1, 65536), metavar='PORT', default=5173)
    start_parser.add_argument('--backend-port', type=int, choices=range(1, 65536), metavar='PORT')
    subparsers.add_parser('stop', help='스크립트가 실행한 서버만 종료')
    args = parser.parse_args()
    os.umask(0o077)
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    with (RUNTIME / 'control.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == 'start':
            start(args)
        else:
            for name in ('frontend', 'backend'):
                record = read_record(name)
                if record:
                    terminate(record)
                    (RUNTIME / f'{name}.json').unlink(missing_ok=True)
            print('종료 완료: 스크립트가 실행한 서버만 정리했습니다. DB는 종료하지 않았습니다.')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, OSError) as error:
        print(f'오류: {error}', file=sys.stderr)
        sys.exit(1)

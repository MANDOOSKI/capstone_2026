"""수집기 실행:  cd capstone/backend && .venv/bin/python -m collector

스레드: Syslog UDP · Syslog TCP · 저장(flush) · REST 스케줄러 · 업로드 처리 · heartbeat.
SIGINT/SIGTERM → 수신 중단 → 남은 버퍼 저장 → service_status DOWN → 종료.
"""
import json
import logging
import os
import signal
import sys
import threading

from config import Config
from database.db import connect
from services.common import config_value

from .sources import RestScheduler, TcpServer, allowlist, bind_sockets, udp_loop, upload_loop
from .store import Stats, Store, setting

log = logging.getLogger('collector')

SERVICE_CODE = 'COLLECTOR'
SERVICE_NAME = '수집기'
VERSION = '0.1.0'


def status_message(snapshot):
    """service_status.message JSON (웹 화면과의 공유 계약). message 는 07 에서 TEXT 로 바뀜."""
    body = {'syslog': {'port': config_value('SYSLOG_PORT'), 'protocols': ['UDP', 'TCP'],
                       'bind': config_value('SYSLOG_BIND')}} | snapshot
    return json.dumps(body, ensure_ascii=False)


def heartbeat(config, status, message):
    try:
        with connect(config) as conn:
            conn.execute(
                """
                INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
                VALUES (%s, %s, %s, %s, %s, now())
                ON CONFLICT (service_code) DO UPDATE
                   SET status = EXCLUDED.status, version = EXCLUDED.version,
                       message = EXCLUDED.message, last_heartbeat_at = EXCLUDED.last_heartbeat_at
                """, (SERVICE_CODE, SERVICE_NAME, status, VERSION, message))
    except Exception as e:  # noqa: BLE001 — 상태 기록 실패가 수집을 멈추면 안 된다
        log.warning('service_status 갱신 실패: %s', e)


def heartbeat_loop(config, stats, stop):
    while True:
        snap, errors = stats.snapshot()
        heartbeat(config, 'DEGRADED' if errors else 'UP', status_message(snap))
        try:
            with connect(config) as conn:
                interval = setting(conn, 'collect.heartbeat_sec')
        except Exception:  # noqa: BLE001
            interval = config_value('COLLECT_FLUSH_SEC')
        if stop.wait(interval):
            return


def main():
    os.umask(0o077)  # 수집기가 만드는 파일은 소유자만 읽기 · 쓰기(600). 셸 리다이렉트 로그 파일은 셸이 만들므로 해당 없음
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    config = {k: getattr(Config, k) for k in dir(Config) if k.isupper()}
    stop = threading.Event()
    stats = Stats()
    store = Store(config, stats, stop)

    try:
        udp, tcp = bind_sockets()
    except OSError as e:
        log.error('Syslog 포트 %s:%s 를 열 수 없습니다: %s', config_value('SYSLOG_BIND'), config_value('SYSLOG_PORT'), e)
        return 1
    tcp_server = TcpServer(tcp, store, stats, stop)
    allowlist()  # REST_ALLOWED_PRIVATE 형식 오류를 시작할 때 로그로 남긴다

    def on_signal(signum, _frame):
        log.info('종료 신호(%s) 수신', signal.Signals(signum).name)
        stop.set()
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    flusher = threading.Thread(target=store.run, name='store-flush')
    flusher.start()
    # 대상 목록을 처음 읽기 전에 받은 로그가 미등록으로 버려지지 않도록 기다린다
    while not store.targets_ready.wait(config_value('COLLECT_FLUSH_SEC')) and not stop.is_set():
        log.warning('수집 대상 목록을 아직 읽지 못했습니다 (DB 연결 확인)')

    receivers = [threading.Thread(target=udp_loop, args=(udp, store, stats, stop), name='syslog-udp'),
                 threading.Thread(target=tcp_server.serve, name='syslog-tcp')]
    workers = [threading.Thread(target=RestScheduler(config, stats, stop).run, name='rest-scheduler', daemon=True),
               threading.Thread(target=upload_loop, args=(config, stats, stop), name='upload', daemon=True),
               threading.Thread(target=heartbeat_loop, args=(config, stats, stop), name='heartbeat', daemon=True)]
    for t in receivers + workers:
        t.start()
    log.info('수집기 시작: Syslog UDP/TCP %s:%s', config_value('SYSLOG_BIND'), config_value('SYSLOG_PORT'))

    stop.wait()
    for t in receivers:
        t.join()
    tcp_server.close_all()
    udp.close()
    tcp.close()
    flusher.join()
    store.tick()  # 종료 직전까지 받은 로그 저장
    snap, _ = stats.snapshot()
    heartbeat(config, 'DOWN', status_message(snap))
    log.info('수집기 종료: 저장 %d건', snap['stored_total'])
    return 0


if __name__ == '__main__':
    sys.exit(main())

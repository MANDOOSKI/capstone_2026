"""탐지기 실행:  cd capstone/backend && .venv/bin/python -m detector

영역5 보강 D3: 탐지 엔진을 웹에서 떼어 낸 별도 프로세스 (수집기 · 파서와 같은 구조, Flask 앱 없음).
엔진 로직은 services.detect.DetectionEngine 을 그대로 쓴다.
- DETECTION_INTERVAL_SEC 초마다 run_all (쌓인 이벤트가 없어질 때까지 배치 반복)
- 처리 위치는 DB(parse_cursor 'detector'), 여러 프로세스는 advisory lock 으로 한 곳만 실행 (services.detect 참고)
- heartbeat: service_status DETECTOR 행, detect.heartbeat_sec 주기 (탐지가 길게 걸려도 상태가 끊기지 않게 별도 스레드)
- SIGINT/SIGTERM: 진행 중 배치를 마치고 종료, DOWN 기록
- 영역 6: 탐지 뒤 대시보드 시간별 집계(services.dashboard.aggregate_safe). 자기 연결 · 시간 상한, 실패해도 탐지는 계속
- 영역 8: 하루 한 번 log.purge_time 이 지나면 보관 기간 정리(services.retention, 별도 스레드 · 자기 연결)
"""
import logging
import os
import signal
import sys
import threading

from config import Config
from database.db import connect
from services import dashboard, detect, retention, settings
from services.common import config_value

log = logging.getLogger('detector')


class Status:
    """heartbeat 스레드가 쓸 마지막 상태 (status, message)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.value = ('UP', '시작')

    def set(self, status, message):
        with self.lock:
            self.value = (status, message)

    def get(self):
        with self.lock:
            return self.value


def heartbeat_loop(config, status, stop):
    while True:
        detect.heartbeat(config, *status.get())
        try:
            with connect(config) as conn:
                interval = float(settings.get(conn, 'detect.heartbeat_sec'))
        except Exception:  # noqa: BLE001
            interval = config_value('DETECTION_INTERVAL_SEC')
        if stop.wait(interval):
            return


def tick(engine, config, status, stop):
    """한 회차: 탐지 → 대시보드 시간별 집계. 집계는 탐지와 다른 연결 · 트랜잭션이고 예외를 내지 않는다."""
    try:
        r = engine.run_all()
        if r.get('skipped') and not r['processed']:
            status.set('UP', '다른 탐지기 프로세스가 실행 중이라 이번 회차를 건너뜀')
        else:
            status.set('UP', f"최근 실행: 이벤트 {r['processed']}건 처리, 위협 이벤트 {r['created']}건 생성")
    except Exception as e:  # noqa: BLE001 — DB 연결 실패 등: 커서는 그대로라 다음 회차에 다시
        log.exception('탐지 엔진 실행 실패')
        # 보안점검: 상태 화면에는 오류 종류만 (예외 문구에 DB 호스트 · 포트 · 계정이 들어갈 수 있다. 원문은 로그에)
        status.set('DEGRADED', f'탐지 실패: {type(e).__name__}')
        detect.heartbeat(config, 'DEGRADED', f'탐지 실패: {type(e).__name__}')
    dashboard.aggregate_safe(config, stop)
    retention.start_due(config)


def main():
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    config = {k: getattr(Config, k) for k in dir(Config) if k.isupper()}
    stop = threading.Event()
    status = Status()
    engine = detect.DetectionEngine(config, config['DETECTION_BATCH_SIZE'], stop=stop)

    def on_signal(signum, _frame):
        log.info('종료 신호(%s) 수신', signal.Signals(signum).name)
        stop.set()
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    threading.Thread(target=heartbeat_loop, args=(config, status, stop), name='heartbeat', daemon=True).start()
    log.info('탐지기 시작')
    while not stop.is_set():
        tick(engine, config, status, stop)
        stop.wait(config_value('DETECTION_INTERVAL_SEC'))
    detect.heartbeat(config, 'DOWN', '탐지기 종료')
    log.info('탐지기 종료')
    return 0


if __name__ == '__main__':
    sys.exit(main())

import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    SECRET_KEY = os.environ['SECRET_KEY']
    DB_HOST = os.environ['DB_HOST']
    DB_PORT = os.environ['DB_PORT']
    DB_NAME = os.environ['DB_NAME']
    DB_USER = os.environ['DB_USER']
    DB_PASSWORD = os.environ['DB_PASSWORD']

    # dev: /api/dev/** (테스트 이벤트 생성 · 탐지 즉시 실행) 활성화. 운영은 prod
    APP_PROFILE = os.environ.get('APP_PROFILE', 'dev')
    # 탐지 엔진: 실행 여부, 주기(초), 1회 읽는 이벤트 수, 기동 시 다시 확인할 과거 범위(분)
    DETECTION_ENABLED = os.environ.get('DETECTION_ENABLED', '1') == '1'
    DETECTION_INTERVAL_SEC = float(os.environ.get('DETECTION_INTERVAL_SEC', '10'))
    DETECTION_BATCH_SIZE = int(os.environ.get('DETECTION_BATCH_SIZE', '1000'))
    DETECTION_STARTUP_LOOKBACK_MIN = int(os.environ.get('DETECTION_STARTUP_LOOKBACK_MIN', '60'))
    # 로그인 세션 쿠키 이름 (admin_session.token_hash = SHA-256(쿠키 값))
    SESSION_TOKEN_COOKIE = os.environ.get('SESSION_TOKEN_COOKIE', 'session_token')
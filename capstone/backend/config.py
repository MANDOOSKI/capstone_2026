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
    APP_PROFILE = os.environ.get('APP_PROFILE', 'prod')
    # 실행 주소 · 포트 (python run.py). 0.0.0.0: Windows 브라우저에서 VM 으로 접속
    APP_HOST = os.environ.get('APP_HOST', '0.0.0.0')
    APP_PORT = int(os.environ.get('APP_PORT', '31345'))
    # 디버거(원격 코드 실행 가능)는 FLASK_DEBUG=1 일 때만. 운영에서는 반드시 0
    APP_DEBUG = os.environ.get('FLASK_DEBUG', '0') == '1'
    # 요청 본문 최대 크기(바이트). 초과는 413
    MAX_CONTENT_LENGTH = int(os.environ.get('MAX_REQUEST_BYTES', '65536'))
    # system_setting 캐시 시간(초). 화면에서 바꾼 값은 최대 이 시간 뒤 반영
    SETTINGS_CACHE_SEC = float(os.environ.get('SETTINGS_CACHE_SEC', '60'))
    # Argon2id 파라미터 (기본값 OWASP 최소 권장치). 바꾸면 다음 로그인 때 재해시
    ARGON2_TIME_COST = int(os.environ.get('ARGON2_TIME_COST', '2'))
    ARGON2_MEMORY_KIB = int(os.environ.get('ARGON2_MEMORY_KIB', '19456'))
    ARGON2_PARALLELISM = int(os.environ.get('ARGON2_PARALLELISM', '1'))
    # 없는 ID 가짜 잠금 카운터 최대 항목 수 (프로세스 메모리)
    AUTH_GHOST_MAX = int(os.environ.get('AUTH_GHOST_MAX', '10000'))
    # 로그인 · 비밀번호 변경(Argon2 해시 계산) 동시 처리 상한. 넘치면 즉시 429
    AUTH_MAX_CONCURRENT = int(os.environ.get('AUTH_MAX_CONCURRENT', '4'))
    # 탐지 엔진: 실행 여부, 주기(초), 1회 읽는 이벤트 수, 기동 시 다시 확인할 과거 범위(분)
    DETECTION_ENABLED = os.environ.get('DETECTION_ENABLED', '1') == '1'
    DETECTION_INTERVAL_SEC = float(os.environ.get('DETECTION_INTERVAL_SEC', '10'))
    DETECTION_BATCH_SIZE = int(os.environ.get('DETECTION_BATCH_SIZE', '1000'))
    DETECTION_STARTUP_LOOKBACK_MIN = int(os.environ.get('DETECTION_STARTUP_LOOKBACK_MIN', '60'))
    # 로그인 세션 쿠키 이름 (admin_session.token_hash = SHA-256(쿠키 값))
    SESSION_TOKEN_COOKIE = os.environ.get('SESSION_TOKEN_COOKIE', 'session_token')
    # 세션 쿠키 Secure 속성. HTTPS 로 운영할 때만 1 (HTTP 에서 켜면 쿠키가 전송되지 않음)
    SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', '0') == '1'

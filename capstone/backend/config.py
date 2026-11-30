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
    # 탐지기(python -m detector): 실행 주기(초), 1회 읽는 이벤트 수
    # 영역5 보강 D3/D5: DETECTION_ENABLED(웹 안 실행 여부)는 웹이 더 이상 탐지하지 않아 삭제,
    #   DETECTION_STARTUP_LOOKBACK_MIN 은 설정값 detect.startup_lookback_min 으로 옮겨 삭제 (.env 에 남아 있어도 무시됨)
    DETECTION_INTERVAL_SEC = float(os.environ.get('DETECTION_INTERVAL_SEC', '10'))
    DETECTION_BATCH_SIZE = int(os.environ.get('DETECTION_BATCH_SIZE', '1000'))
    # 로그인 세션 쿠키 이름 (admin_session.token_hash = SHA-256(쿠키 값))
    SESSION_TOKEN_COOKIE = os.environ.get('SESSION_TOKEN_COOKIE', 'session_token')
    # 세션 쿠키 Secure 속성. HTTPS 로 운영할 때만 1 (HTTP 에서 켜면 쿠키가 전송되지 않음)
    SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', '0') == '1'

    # 영역 2 웹 업로드
    # 로그 파일 업로드 요청 본문 최대 크기(바이트). 이 경로만 MAX_REQUEST_BYTES 대신 적용. 초과는 413
    UPLOAD_MAX_BYTES = int(os.environ.get('UPLOAD_MAX_BYTES', '52428800'))
    # 업로드 파일 저장 디렉터리 (권한 0700, 파일 이름은 SHA-256). 기본값은 백엔드 기준 instance/uploads
    UPLOAD_DIR = os.path.abspath(os.environ.get(
        'UPLOAD_DIR', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'uploads')))
    # 업로드 후에도 UPLOAD_DIR 디스크에 남아야 하는 최소 공간(바이트). 부족하면 507
    UPLOAD_MIN_FREE_BYTES = int(os.environ.get('UPLOAD_MIN_FREE_BYTES', '1073741824'))

    # ───── 로그 수집기 (python -m collector) ─────
    # Syslog 수신 주소 · 포트 (UDP · TCP 공용). 514 는 root 권한이 필요해 기본 5514
    SYSLOG_BIND = os.environ.get('SYSLOG_BIND', '0.0.0.0')
    SYSLOG_PORT = int(os.environ.get('SYSLOG_PORT', '5514'))
    # 메시지 최대 길이(바이트). 넘는 부분은 잘라서 저장
    SYSLOG_MAX_MESSAGE_BYTES = int(os.environ.get('SYSLOG_MAX_MESSAGE_BYTES', '8192'))
    # TCP 동시 연결 상한 · 유휴 연결 끊기(초)
    SYSLOG_MAX_TCP_CONN = int(os.environ.get('SYSLOG_MAX_TCP_CONN', '100'))
    SYSLOG_TCP_IDLE_SEC = float(os.environ.get('SYSLOG_TCP_IDLE_SEC', '60'))
    # 송신지 IP 하나의 TCP 동시 연결 상한 (한 IP 가 연결 슬롯을 독차지하지 못하게)
    SYSLOG_MAX_TCP_CONN_PER_IP = int(os.environ.get('SYSLOG_MAX_TCP_CONN_PER_IP', '4'))
    # 미등록 송신지 IP 집계 최대 항목 수 (넘으면 최근 수신이 가장 오래된 것부터 제거)
    COLLECT_UNKNOWN_MAX = int(os.environ.get('COLLECT_UNKNOWN_MAX', '1000'))
    # 버퍼를 DB 에 저장하는 주기(초) · 건수. 먼저 차는 쪽에서 저장
    COLLECT_FLUSH_SEC = float(os.environ.get('COLLECT_FLUSH_SEC', '1'))
    COLLECT_BATCH_SIZE = int(os.environ.get('COLLECT_BATCH_SIZE', '500'))
    # DB 장애 중 메모리에 쌓아 둘 최대 건수. 넘으면 새 로그를 버리고 오류로 집계
    COLLECT_BUFFER_MAX = int(os.environ.get('COLLECT_BUFFER_MAX', '100000'))
    # 같은 버퍼의 원문 바이트 합계 상한. 넘으면 새 로그를 버리고 buffer_dropped 로 집계
    COLLECT_BUFFER_MAX_BYTES = int(os.environ.get('COLLECT_BUFFER_MAX_BYTES', str(128 * 1024 * 1024)))
    # REST API 수집: 응답 시간 제한(초) · 응답 최대 크기(바이트)
    REST_TIMEOUT_SEC = float(os.environ.get('REST_TIMEOUT_SEC', '10'))
    REST_MAX_RESPONSE_BYTES = int(os.environ.get('REST_MAX_RESPONSE_BYTES', str(10 * 1024 * 1024)))
    # REST 요청 하나의 전체 시간 상한(초). 조금씩 느리게 보내는 서버 대비 (REST_TIMEOUT_SEC 는 소켓 읽기 1회 기준)
    REST_TOTAL_TIMEOUT_SEC = float(os.environ.get('REST_TOTAL_TIMEOUT_SEC', '30'))
    # api_credential_ref 로 허용하는 환경변수 이름 접두사 (접두사 + 대문자 · 숫자 · _ 1~50자). 웹 검증도 같은 값 사용
    REST_TOKEN_PREFIX = os.environ.get('REST_TOKEN_PREFIX', 'COLLECT_TOKEN_')
    # REST 수집에서 예외로 허용할 내부 주소 (SSRF 방지: 그 밖의 loopback · 사설 · 링크로컬 등은 차단)
    # 쉼표 구분. 항목: IP:포트 (127.0.0.1:18080) · [IPv6]:포트 ([::1]:18080) · CIDR (10.20.0.0/16, 포트 무관). 기본은 예외 없음
    REST_ALLOWED_PRIVATE = os.environ.get('REST_ALLOWED_PRIVATE', '')
    # 수집기가 업로드 처리 대기 작업(collect_job MANUAL)을 확인하는 주기(초)
    UPLOAD_POLL_SEC = float(os.environ.get('UPLOAD_POLL_SEC', '2'))

    # 영역 3 웹 (로그 조회 · SIEM 자체 기록)
    # 원본 로그 검색 결과 전체 상한(건). 넘으면 앞부분만 보여 주고 조건을 좁히도록 안내
    RAW_SEARCH_MAX_ROWS = int(os.environ.get('RAW_SEARCH_MAX_ROWS', '1000'))
    # SIEM 자체 기록(로그인 · 잠금 · 로그아웃 · 관리자 작업)을 로컬 syslog(authpriv)로 남길지 · 프로그램 이름(ident)
    SIREN_SYSLOG_ENABLED = os.environ.get('SIREN_SYSLOG_ENABLED', '1') == '1'
    SIREN_SYSLOG_IDENT = os.environ.get('SIREN_SYSLOG_IDENT', 'siren')
    # 자체 기록 전송 대기 큐 최대 건수. 가득 차면 버리고 건수만 센다 (요청은 기다리지 않음)
    SELFLOG_QUEUE_MAX = int(os.environ.get('SELFLOG_QUEUE_MAX', '1000'))
    # 로그 조회 목록 쿼리 시간 상한(ms). 넘으면 400 (기간을 줄이거나 조건 추가 안내)
    LOGS_QUERY_TIMEOUT_MS = int(os.environ.get('LOGS_QUERY_TIMEOUT_MS', '5000'))
    # 보고서 PDF 글꼴(system_setting report.font_path)이 있어도 되는 디렉터리 (콜론 구분, 실제 경로 기준)
    REPORT_FONT_DIRS = os.environ.get('REPORT_FONT_DIRS', '/usr/share/fonts:/usr/local/share/fonts')
    # 저장 공간 화면의 디스크 사용량 경로. 비우면 / (앱 롤은 PostgreSQL data_directory 를 읽을 권한이 없다)
    STORAGE_PATH = os.environ.get('STORAGE_PATH', '')
    # SIEM 자체 기록용 내부 수집 대상 이름의 기본값. 실제 값은 system_setting parse.self_target_name (없을 때만 이 값)
    SELF_TARGET_NAME_DEFAULT = 'SIEM 자체 기록'

    # ───── 파서 (python -m parser) ─────
    # raw_log(PENDING) 를 한 번에 가져와 파싱하는 건수 · 대기 행이 없을 때 다시 확인하는 주기(초)
    PARSE_BATCH_SIZE = int(os.environ.get('PARSE_BATCH_SIZE', '500'))
    PARSE_POLL_SEC = float(os.environ.get('PARSE_POLL_SEC', '1'))
    # 규칙 정규식을 대 보는 본문 앞 길이(글자). 정규식 비용 상한 (넘는 부분은 매칭 · 추출하지 않음)
    PARSE_MATCH_MAX_BYTES = int(os.environ.get('PARSE_MATCH_MAX_BYTES', '2048'))
    # 처리 도중 파서가 종료된 회차가 이 횟수를 넘은 원본 로그는 FAIL(반복 처리 실패)로 건너뜀
    PARSE_MAX_INFLIGHT_RETRY = int(os.environ.get('PARSE_MAX_INFLIGHT_RETRY', '3'))

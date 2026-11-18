-- TB_05 log_type · 로그 유형 코드
CREATE TABLE log_type (
    log_type_code VARCHAR(20) PRIMARY KEY,          -- AUTH/SYSTEM/NETWORK/WEB
    name          VARCHAR(50) NOT NULL,
    sort_order    SMALLINT    NOT NULL DEFAULT 0
);

-- 코드 정의 시트: log_type
INSERT INTO log_type (log_type_code, name) VALUES
    ('AUTH',    '인증'),
    ('SYSTEM',  '시스템'),
    ('NETWORK', '네트워크'),
    ('WEB',     '웹');

-- TB_06 collect_target · 수집 대상
CREATE TABLE collect_target (
    target_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name               VARCHAR(100) NOT NULL,       -- 예: web-01. 삭제되지 않은 대상 내 유일
    ip_address         INET         NOT NULL,
    description        VARCHAR(500),
    log_type_code      VARCHAR(20)  NOT NULL REFERENCES log_type (log_type_code),
    collect_method     VARCHAR(20)  NOT NULL,       -- SYSLOG/REST_API/FILE_UPLOAD
    syslog_protocol    VARCHAR(10),                 -- UDP/TCP/TLS (SYSLOG일 때)
    syslog_port        INTEGER,                     -- 기본 514
    api_url            VARCHAR(500),                -- REST_API일 때
    api_credential_ref VARCHAR(200),                -- 비밀 저장소 키 이름. 토큰 원문을 DB에 저장하지 않음
    collect_cron       VARCHAR(50),                 -- REST_API 배치 주기(cron). 예: '0 2 * * *'
    is_active          BOOLEAN      NOT NULL DEFAULT TRUE,
    last_collected_at  TIMESTAMPTZ,
    created_by         BIGINT       REFERENCES admin_user (user_id),
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    deleted_at         TIMESTAMPTZ,                 -- 논리 삭제
    CHECK (collect_method IN ('SYSLOG','REST_API','FILE_UPLOAD'))
);

CREATE UNIQUE INDEX uq_collect_target_name ON collect_target (name) WHERE deleted_at IS NULL;

-- TB_07 upload_file · 업로드 파일
CREATE TABLE upload_file (
    file_id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id     BIGINT       NOT NULL REFERENCES collect_target (target_id),
    log_type_code VARCHAR(20)  NOT NULL REFERENCES log_type (log_type_code),
    original_name VARCHAR(255) NOT NULL,
    stored_path   VARCHAR(500) NOT NULL,
    file_size     BIGINT       NOT NULL,
    sha256        CHAR(64)     NOT NULL,            -- 같은 파일 재업로드 감지
    encoding      VARCHAR(20),                      -- 감지 실패 시 NULL → 수집 오류
    uploaded_by   BIGINT       NOT NULL REFERENCES admin_user (user_id),
    uploaded_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- TB_08 collect_job · 수집 작업(이력)
CREATE TABLE collect_job (
    job_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id       BIGINT      NOT NULL REFERENCES collect_target (target_id),
    collect_method  VARCHAR(20) NOT NULL,           -- 작업 당시 방식 스냅샷
    trigger_type    VARCHAR(10) NOT NULL,           -- AUTO/MANUAL
    file_id         BIGINT      REFERENCES upload_file (file_id),   -- MANUAL일 때
    started_at      TIMESTAMPTZ NOT NULL,
    finished_at     TIMESTAMPTZ,
    status          VARCHAR(10) NOT NULL,           -- RUNNING/SUCCESS/PARTIAL/FAIL
    collected_count INTEGER     NOT NULL DEFAULT 0,
    duplicate_count INTEGER     NOT NULL DEFAULT 0,
    error_cause     VARCHAR(200),                   -- 예: REST API 응답 시간 초과
    error_message   TEXT,                           -- 예: HTTP 401 Unauthorized
    CHECK (status IN ('RUNNING','SUCCESS','PARTIAL','FAIL')),
    CHECK (trigger_type IN ('AUTO','MANUAL'))
);

CREATE INDEX ix_collect_job_target_time ON collect_job (target_id, started_at DESC);
CREATE INDEX ix_collect_job_fail ON collect_job (started_at DESC) WHERE status IN ('FAIL','PARTIAL');

-- TB_09 raw_log · 원본 로그
CREATE TABLE raw_log (
    raw_log_id    BIGSERIAL,
    received_at   TIMESTAMPTZ NOT NULL,             -- SIEM이 수신·적재한 시각
    target_id     BIGINT      NOT NULL REFERENCES collect_target (target_id),
    job_id        BIGINT      REFERENCES collect_job (job_id),
    log_type_code VARCHAR(20) NOT NULL REFERENCES log_type (log_type_code),
    sender_ip     INET,                             -- Syslog 패킷 출발지
    raw_message   TEXT        NOT NULL,
    dedup_hash    CHAR(64)    NOT NULL,             -- SHA-256(원문)
    parse_status  VARCHAR(10) NOT NULL DEFAULT 'PENDING',   -- PENDING/SUCCESS/FAIL
    PRIMARY KEY (raw_log_id, received_at),          -- 파티션 키 포함
    CHECK (parse_status IN ('PENDING','SUCCESS','FAIL'))
) PARTITION BY RANGE (received_at);

CREATE INDEX ix_raw_log_dedup       ON raw_log (target_id, dedup_hash);
CREATE INDEX ix_raw_log_target_time ON raw_log (target_id, received_at DESC);
CREATE INDEX ix_raw_log_pending     ON raw_log (received_at) WHERE parse_status = 'PENDING';

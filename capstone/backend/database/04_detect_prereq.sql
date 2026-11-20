-- 탐지 · 경보(05)가 참조하는 선행 테이블 · 파티션
-- 원래 담당: 파싱 · 정규화(WBS 3.5) · 시스템 정보(WBS 3.9) · 파티션 정책(WBS 2.6)
-- 해당 담당 SQL 파일이 생기면 겹치는 부분은 이 파일에서 지운다.

-- 명세서 '시간 기준': TIMESTAMPTZ(UTC) → 파티션 경계도 UTC 기준
SET TimeZone = 'UTC';

-- TB_11 event_type · 이벤트 유형 코드
CREATE TABLE event_type (
    event_type_code  VARCHAR(50)  PRIMARY KEY,      -- 예: ssh_auth_failed, sudo_exec, user_created
    name             VARCHAR(100) NOT NULL,
    log_type_code    VARCHAR(20)  NOT NULL REFERENCES log_type (log_type_code),
    attack_type      VARCHAR(50),                   -- NULL이면 공격 통계 제외
    mitre_technique  VARCHAR(20),                   -- [권장] 예: T1110
    default_severity VARCHAR(10),                   -- 탐지 규칙에 걸리지 않은 이벤트의 등급
    CHECK (default_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
);

-- 이벤트 유형 (LO_02_01 탐지 대상 5종에 필요한 유형. WBS 2.7 확정 시 교체)
INSERT INTO event_type (event_type_code, name, log_type_code) VALUES
    ('ssh_auth_failed',    'SSH 인증 실패',     'AUTH'),
    ('ssh_login_success',  'SSH 로그인 성공',   'AUTH'),
    ('sudo_exec',          'sudo 명령 실행',    'AUTH'),
    ('user_created',       '사용자 계정 생성',  'SYSTEM'),
    ('user_deleted',       '사용자 계정 삭제',  'SYSTEM'),
    ('usermod',            '사용자 권한 변경',  'SYSTEM'),
    ('auditd_stopped',     '감사 서비스 중지',  'SYSTEM'),
    ('audit_rule_changed', '감사 규칙 변경',    'SYSTEM'),
    ('http_403',           'HTTP 403 응답',     'WEB');

-- TB_13 normalized_event · 정규화 이벤트 (월 단위 RANGE 파티션)
CREATE TABLE normalized_event (
    event_id        BIGSERIAL    NOT NULL,
    event_time      TIMESTAMPTZ  NOT NULL,          -- 로그 원문에서 추출한 시각
    raw_log_id      BIGINT       NOT NULL,          -- raw_log 파티션 참조(애플리케이션 보장)
    raw_received_at TIMESTAMPTZ  NOT NULL,
    target_id       BIGINT       NOT NULL REFERENCES collect_target (target_id),
    log_type_code   VARCHAR(20)  NOT NULL REFERENCES log_type (log_type_code),
    event_type_code VARCHAR(50)  NOT NULL REFERENCES event_type (event_type_code),
    source_ip       INET,
    dest_ip         INET,
    dest_port       INTEGER,
    user_account    VARCHAR(100),
    host_name       VARCHAR(100),
    severity        VARCHAR(10),                    -- 탐지된 경우 위협 이벤트 등급 반영. 미부여 NULL
    extra           JSONB,                          -- 표준 필드 외 값(sudo COMMAND, HTTP path 등)
    normalized_json JSONB        NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (event_id, event_time),             -- 파티션 키 포함
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
) PARTITION BY RANGE (event_time);

CREATE INDEX ix_event_time     ON normalized_event (event_time DESC);
CREATE INDEX ix_event_src_ip   ON normalized_event (source_ip, event_time DESC);
CREATE INDEX ix_event_user     ON normalized_event (user_account, event_time DESC);
CREATE INDEX ix_event_type     ON normalized_event (event_type_code, event_time DESC);
CREATE INDEX ix_event_severity ON normalized_event (severity, event_time DESC) WHERE severity IS NOT NULL;

-- TB_26 service_status · 서비스 상태 (탐지 엔진이 DETECTOR 행을 갱신)
CREATE TABLE service_status (
    service_code      VARCHAR(30)  PRIMARY KEY,     -- SYSLOG_RECEIVER/PARSER/DETECTOR/API_COLLECTOR/DB
    name              VARCHAR(50)  NOT NULL,
    status            VARCHAR(10)  NOT NULL,        -- UP/DOWN/DEGRADED
    version           VARCHAR(20),
    message           VARCHAR(300),
    last_heartbeat_at TIMESTAMPTZ  NOT NULL
);

-- 월 단위 파티션 (raw_log · normalized_event). 2026-10 ~ 2027-12 초기분.
-- 다음 달 자동 생성 · 보관 기간 경과 DROP은 WBS 2.6에서 처리
DO $$
DECLARE
    m DATE;
BEGIN
    FOR m IN SELECT generate_series(DATE '2026-10-01', DATE '2027-12-01', INTERVAL '1 month')::date LOOP
        EXECUTE format('CREATE TABLE IF NOT EXISTS raw_log_%s PARTITION OF raw_log FOR VALUES FROM (%L) TO (%L)',
                       to_char(m, 'YYYY_MM'), m, (m + INTERVAL '1 month')::date);
        EXECUTE format('CREATE TABLE normalized_event_%s PARTITION OF normalized_event FOR VALUES FROM (%L) TO (%L)',
                       to_char(m, 'YYYY_MM'), m, (m + INTERVAL '1 month')::date);
    END LOOP;
END $$;

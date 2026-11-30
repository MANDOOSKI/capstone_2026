-- 5. 보안 위협 탐지 및 경보 관리 (WBS 5 · 기능정의서 No 117–152)
-- 01_auth · 02_log_collect · 04_detect_prereq 다음에 실행

-- TB_14 detection_rule · 탐지 규칙
CREATE TABLE detection_rule (
    rule_id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            VARCHAR(100) NOT NULL,
    description     VARCHAR(500),
    detect_method   VARCHAR(20)  NOT NULL,          -- CONDITION(조건 기반)/THRESHOLD(반복 행위)
    log_type_code   VARCHAR(20)  REFERENCES log_type (log_type_code),
    event_type_code VARCHAR(50)  REFERENCES event_type (event_type_code),   -- 여러 유형이면 condition_expr에 기술
    condition_expr  JSONB        NOT NULL,          -- 예: {"all":[{"field":"extra.USER","op":"eq","value":"root"}]}
    group_by        VARCHAR(20),                    -- SOURCE_IP/USER_ACCOUNT/TARGET (THRESHOLD일 때)
    time_window_sec INTEGER,                        -- THRESHOLD일 때 필수
    threshold_count INTEGER,                        -- THRESHOLD일 때 필수
    severity        VARCHAR(10)  NOT NULL,
    suppress_sec    INTEGER      NOT NULL DEFAULT 0,   -- [권장] 같은 그룹 키 재탐지 억제(초)
    exceptions      JSONB,                          -- [권장] 예: {"source_ip":["192.0.2.0/28"],"user_account":["svc-scanner"]}
    mitre_technique VARCHAR(20),                    -- [권장]
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    version         INTEGER      NOT NULL DEFAULT 1,   -- 수정 시 +1
    created_by      BIGINT       REFERENCES admin_user (user_id),
    updated_by      BIGINT       REFERENCES admin_user (user_id),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    deleted_at      TIMESTAMPTZ,                    -- 논리 삭제(과거 탐지 근거 보존)
    CHECK (detect_method IN ('CONDITION','THRESHOLD')),
    CHECK (detect_method <> 'THRESHOLD' OR (time_window_sec > 0 AND threshold_count > 0 AND group_by IS NOT NULL)),
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
);

-- TB_15 threat_event · 위협 이벤트(탐지 결과)
CREATE TABLE threat_event (
    threat_id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    threat_no            VARCHAR(30)  NOT NULL UNIQUE,   -- 예: EVT-20261020-0412
    rule_id              BIGINT       NOT NULL REFERENCES detection_rule (rule_id),
    rule_version         INTEGER      NOT NULL,
    detected_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
    first_event_time     TIMESTAMPTZ  NOT NULL,
    last_event_time      TIMESTAMPTZ  NOT NULL,
    group_key            VARCHAR(200),              -- 예: 203.0.113.47 / deploy@db-01
    source_ip            INET,
    user_account         VARCHAR(100),
    target_id            BIGINT       REFERENCES collect_target (target_id),
    log_type_code        VARCHAR(20)  NOT NULL REFERENCES log_type (log_type_code),
    event_count          INTEGER      NOT NULL DEFAULT 1,
    severity             VARCHAR(10)  NOT NULL,     -- 재정의 승인 시 변경
    original_severity    VARCHAR(10)  NOT NULL,     -- 자동 부여 등급
    evidence             JSONB        NOT NULL,     -- 예: {"cond":"> 10회 / 5분","observed":"318회 / 5분"}
    cause                VARCHAR(500),
    flow_summary         TEXT,
    summary_generated_at TIMESTAMPTZ,
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    CHECK (original_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
);

CREATE INDEX ix_threat_detected ON threat_event (detected_at DESC);
CREATE INDEX ix_threat_severity ON threat_event (severity, detected_at DESC);
CREATE INDEX ix_threat_src_ip   ON threat_event (source_ip, detected_at DESC);
CREATE INDEX ix_threat_user     ON threat_event (user_account, detected_at DESC);
CREATE INDEX ix_threat_rule     ON threat_event (rule_id, detected_at DESC);

-- TB_16 threat_event_link · 위협 이벤트-관련 로그 연결
CREATE TABLE threat_event_link (
    threat_id  BIGINT      NOT NULL REFERENCES threat_event (threat_id),
    event_id   BIGINT      NOT NULL,                -- normalized_event 파티션 참조(애플리케이션 보장)
    event_time TIMESTAMPTZ NOT NULL,                -- 파티션 프루닝용
    raw_log_id BIGINT      NOT NULL,                -- '관련 로그 원문' 바로 조회용
    PRIMARY KEY (threat_id, event_id)
);

-- TB_21 incident · 인시던트 [권장·확장] (alert.incident_id가 참조. 기능은 2차 범위)
CREATE TABLE incident (
    incident_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_no VARCHAR(20)  NOT NULL UNIQUE,
    title       VARCHAR(300) NOT NULL,
    severity    VARCHAR(10)  NOT NULL,
    status      VARCHAR(10)  NOT NULL DEFAULT 'OPEN',   -- OPEN/INVESTIGATING/CLOSED
    assignee_id BIGINT       REFERENCES admin_user (user_id),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    closed_at   TIMESTAMPTZ,
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
);

-- TB_18 alert · 경보
CREATE TABLE alert (
    alert_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_no          VARCHAR(20)  NOT NULL UNIQUE,  -- 예: ALT-0091 (시퀀스 기반, 접미사 금지)
    threat_id         BIGINT       NOT NULL UNIQUE REFERENCES threat_event (threat_id),
    severity          VARCHAR(10)  NOT NULL,
    title             VARCHAR(300) NOT NULL,
    status            VARCHAR(10)  NOT NULL DEFAULT 'NEW',   -- NEW(미확인)/ACK(확인)/RESOLVED(처리 완료)
    is_false_positive BOOLEAN      NOT NULL DEFAULT FALSE,
    assignee_id       BIGINT       REFERENCES admin_user (user_id),   -- [권장]
    incident_id       BIGINT       REFERENCES incident (incident_id), -- [권장·확장]
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    acked_at          TIMESTAMPTZ,
    resolved_at       TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CHECK (status IN ('NEW','ACK','RESOLVED')),
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
);

CREATE INDEX ix_alert_created  ON alert (created_at DESC);
CREATE INDEX ix_alert_status   ON alert (status, created_at DESC);
CREATE INDEX ix_alert_severity ON alert (severity, created_at DESC);

-- TB_19 alert_history · 경보 처리 이력
CREATE TABLE alert_history (
    history_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id   BIGINT        NOT NULL REFERENCES alert (alert_id),
    action     VARCHAR(20)   NOT NULL,              -- STATUS/FALSE_POSITIVE/ASSIGN/COMMENT/SEVERITY(영역 4)
    from_value VARCHAR(50),
    to_value   VARCHAR(50),
    comment    VARCHAR(1000),
    actor_id   BIGINT        REFERENCES admin_user (user_id),   -- 시스템 자동이면 NULL
    created_at TIMESTAMPTZ   NOT NULL DEFAULT now()
);

CREATE INDEX ix_alert_history_alert ON alert_history (alert_id, created_at);

-- TB_20 alert_policy · 경보 발생 정책 (등급별 1행, 5행 고정)
CREATE TABLE alert_policy (
    severity             VARCHAR(10) PRIMARY KEY,
    alert_mode           VARCHAR(20) NOT NULL,      -- IMMEDIATE/THRESHOLD/NONE
    threshold_count      INTEGER,                   -- THRESHOLD일 때. 예: 3
    threshold_window_sec INTEGER,                   -- THRESHOLD일 때. 예: 3600
    updated_by           BIGINT      REFERENCES admin_user (user_id),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (alert_mode IN ('IMMEDIATE','THRESHOLD','NONE')),
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO'))
);

-- 경보 발생 정책 초기값. 코드 정의 'INFO = 경보 대상 아님(기본)' 에 따라 INFO만 NONE (WBS 3.9 확정 시 교체)
INSERT INTO alert_policy (severity, alert_mode) VALUES
    ('CRITICAL', 'IMMEDIATE'),
    ('HIGH',     'IMMEDIATE'),
    ('MEDIUM',   'IMMEDIATE'),
    ('LOW',      'IMMEDIATE'),
    ('INFO',     'NONE');

-- 기본 탐지 규칙: 기능정의서 LO_02_01 탐지 대상 5종 + 화면(RulesPage)의 '웹 관리자 경로 403 반복'
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, time_window_sec, threshold_count, severity, suppress_sec, mitre_technique, is_active)
VALUES
    ('SSH 반복 인증 실패', '무차별 대입 시도', 'THRESHOLD', 'AUTH', 'ssh_auth_failed',
     '{"all":[]}', 'SOURCE_IP', 300, 10, 'CRITICAL', 600, 'T1110', TRUE),
    ('운영 시간 외 로그인', '운영 시간(09–18시) 외 접속', 'CONDITION', 'AUTH', 'ssh_login_success',
     '{"all":[{"field":"event_time","op":"hour_not_between","value":"9-18"}]}',
     'USER_ACCOUNT', NULL, NULL, 'MEDIUM', 3600, 'T1078', TRUE),
    ('sudo root 셸 실행', '관리자 권한 상승', 'CONDITION', 'AUTH', 'sudo_exec',
     '{"all":[{"field":"extra.USER","op":"eq","value":"root"},{"field":"extra.COMMAND","op":"regex","value":"/bin/(ba)?sh"}]}',
     'USER_ACCOUNT', NULL, NULL, 'HIGH', 0, 'T1548', TRUE),
    ('사용자 계정 생성 · 삭제 · 권한 변경', '계정 변경 감시', 'CONDITION', 'SYSTEM', NULL,
     '{"all":[{"field":"event_type_code","op":"in","value":["user_created","user_deleted","usermod"]}]}',
     'TARGET', NULL, NULL, 'HIGH', 0, 'T1136', TRUE),
    ('감사 로그 설정 변경 · 서비스 중지', 'auditd 무력화', 'CONDITION', 'SYSTEM', NULL,
     '{"all":[{"field":"event_type_code","op":"in","value":["auditd_stopped","audit_rule_changed"]}]}',
     'TARGET', NULL, NULL, 'CRITICAL', 0, 'T1562', FALSE),
    ('웹 관리자 경로 403 반복', '관리자 페이지 탐색', 'THRESHOLD', 'WEB', 'http_403',
     '{"all":[{"field":"extra.path","op":"contains","value":"/admin"}]}',
     'SOURCE_IP', 600, 20, 'LOW', 1800, 'T1595', TRUE);

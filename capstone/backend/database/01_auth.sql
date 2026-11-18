-- TB_01 admin_user · 관리자 계정
CREATE TABLE admin_user (
    user_id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login_id            VARCHAR(50)  NOT NULL UNIQUE,
    password_hash       VARCHAR(255) NOT NULL,      -- Argon2id/bcrypt 인코딩 문자열(솔트·파라미터 포함). 평문·단독 SHA-256 금지
    display_name        VARCHAR(50)  NOT NULL,
    role                VARCHAR(20)  NOT NULL DEFAULT 'ANALYST',   -- ADMIN/ANALYST/VIEWER
    failed_login_count  SMALLINT     NOT NULL DEFAULT 0,           -- 성공 시 0으로 초기화
    locked_until        TIMESTAMPTZ,                -- NULL이면 제한 없음. 경과 시 자동 해제
    password_changed_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    mfa_secret_enc      BYTEA,                      -- [권장] TOTP 시크릿. 애플리케이션 키로 암호화 저장
    last_login_at       TIMESTAMPTZ,
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CHECK (role IN ('ADMIN','ANALYST','VIEWER'))
);

-- TB_02 admin_session · 로그인 세션
CREATE TABLE admin_session (
    session_id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash       CHAR(64)     NOT NULL UNIQUE,  -- 쿠키 토큰의 SHA-256. 토큰 원문은 저장하지 않음
    user_id          BIGINT       NOT NULL REFERENCES admin_user (user_id),
    client_ip        INET         NOT NULL,
    user_agent       VARCHAR(500),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_activity_at TIMESTAMPTZ  NOT NULL DEFAULT now(),   -- 페이지 이동마다 갱신
    expires_at       TIMESTAMPTZ  NOT NULL,
    revoked_at       TIMESTAMPTZ                    -- 로그아웃·강제 종료 시 기록
);

CREATE INDEX ix_admin_session_user ON admin_session (user_id, revoked_at);

-- TB_03 login_history · 로그인 이력
CREATE TABLE login_history (
    history_id     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id        BIGINT       REFERENCES admin_user (user_id),   -- 미등록 ID 시도면 NULL
    input_login_id VARCHAR(50)  NOT NULL,
    client_ip      INET         NOT NULL,
    result         VARCHAR(20)  NOT NULL,           -- SUCCESS/FAIL/LOCKED/LOGOUT/EXPIRED
    fail_reason    VARCHAR(50),                     -- BAD_PASSWORD/NO_USER/LOCKED 등. 화면에는 노출하지 않음
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CHECK (result IN ('SUCCESS','FAIL','LOCKED','LOGOUT','EXPIRED'))
);

CREATE INDEX ix_login_history_time ON login_history (created_at DESC);
CREATE INDEX ix_login_history_ip   ON login_history (client_ip, created_at DESC);

-- TB_04 admin_audit_log · 관리자 작업 이력
CREATE TABLE admin_audit_log (
    audit_id     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      BIGINT       REFERENCES admin_user (user_id),     -- 시스템 자동 작업이면 NULL
    menu         VARCHAR(50)  NOT NULL,             -- 예: 위협 탐지 규칙, 로그 수집 관리
    action       VARCHAR(20)  NOT NULL,             -- CREATE/UPDATE/DELETE/APPROVE/REJECT/LOCK/PASSWORD_CHANGE
    target_table VARCHAR(50),
    target_id    VARCHAR(50),
    before_value JSONB,
    after_value  JSONB,
    summary      VARCHAR(500) NOT NULL,             -- 화면 표시용 문장
    client_ip    INET,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE INDEX ix_audit_time   ON admin_audit_log (created_at DESC);
CREATE INDEX ix_audit_target ON admin_audit_log (target_table, target_id);

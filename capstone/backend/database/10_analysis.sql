-- 4. 로그 분석 및 위험 등급 관리 (영역 4 · 기능정의서 No 86–116)
-- 여러 번 실행해도 안전. 01 · 05 · 06 다음, 99(권한) 전에 실행한다.

-- TB_17 severity_override · 위험 등급 재정의 요청 (요청 → 승인/반려/취소)
-- 단위는 threat_event. 승인 시 threat_event.severity 와 연결된 alert.severity 를 바꾼다 (normalized_event 는 그대로)
CREATE TABLE IF NOT EXISTS severity_override (
    override_id     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    threat_id       BIGINT       NOT NULL REFERENCES threat_event (threat_id),
    from_severity   VARCHAR(10)  NOT NULL,          -- 요청 당시 위협 등급 (승인 시 바뀌어 있으면 409)
    to_severity     VARCHAR(10)  NOT NULL,
    reason          VARCHAR(500) NOT NULL,          -- 길이 = 설정 analysis.override_reason_max (테스트가 검증)
    status          VARCHAR(10)  NOT NULL DEFAULT 'PENDING',   -- PENDING/APPROVED/REJECTED/CANCELED
    requested_by    BIGINT       NOT NULL REFERENCES admin_user (user_id),
    requested_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    processed_by    BIGINT       REFERENCES admin_user (user_id),   -- 승인 · 반려한 ADMIN. 요청자 취소면 NULL
    processed_at    TIMESTAMPTZ,
    process_comment VARCHAR(500),                   -- 길이 = 설정 analysis.override_comment_max (테스트가 검증)
    CHECK (status IN ('PENDING','APPROVED','REJECTED','CANCELED')),
    CHECK (from_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    CHECK (to_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    CHECK (from_severity <> to_severity),
    CHECK (requested_by <> processed_by)            -- 자기 요청 승인 · 반려 금지 (processed_by NULL 이면 통과)
);

-- 위협 1건에 대기 중 요청은 하나만
CREATE UNIQUE INDEX IF NOT EXISTS ux_override_pending ON severity_override (threat_id) WHERE status = 'PENDING';
CREATE INDEX IF NOT EXISTS ix_override_threat ON severity_override (threat_id, requested_at DESC);
CREATE INDEX IF NOT EXISTS ix_override_status ON severity_override (status, requested_at DESC);

-- 설정값 (06 방식: 이미 있는 키는 값을 건드리지 않음)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('analysis.override_reason_max',  '500', '위험 등급 재정의 요청 사유 최대 길이(글자). severity_override.reason 컬럼 길이 이하'),
    ('analysis.override_comment_max', '500', '위험 등급 재정의 승인 · 반려 의견 최대 길이(글자). severity_override.process_comment 컬럼 길이 이하'),
    ('analysis.related_window_hours', '24',  '연관 이벤트 · 3줄 요약 맥락을 찾는 위협 전후 시간 범위(시간)'),
    ('analysis.summary_context_types', '5', '3줄 요약 둘째 줄(맥락)에 보여 줄 이벤트 유형 최대 개수 (건수 많은 순)'),
    ('analysis.summary_timeout_ms',   '500',   '3줄 요약 생성 쿼리 시간 상한(ms). 넘으면 요약 없이 두고 상세를 열 때 다시 시도'),
    ('analysis.summary_scan_max',     '10000', '3줄 요약 맥락 집계에 읽는 연관 이벤트 최대 수 (최근순, 넘으면 ''이상'')')
ON CONFLICT (setting_key) DO NOTHING;

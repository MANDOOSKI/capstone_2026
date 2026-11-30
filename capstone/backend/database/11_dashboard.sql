-- 6. 통합 대시보드 (영역 6 · 기능정의서 No 153–186)
-- 여러 번 실행해도 안전. 01 · 02 · 04 · 06 · 08(parse_cursor) 다음, 99(권한) 전에 실행한다.

-- TB_22 user_preference · 사용자 화면 설정 (사용자당 1행, 없으면 기본값)
CREATE TABLE IF NOT EXISTS user_preference (
    user_id           BIGINT      PRIMARY KEY REFERENCES admin_user (user_id),
    theme             VARCHAR(10) NOT NULL DEFAULT 'DARK',      -- LIGHT/DARK
    dashboard_period  VARCHAR(5)  NOT NULL DEFAULT '24H',       -- 1H/24H/7D
    dashboard_widgets JSONB       NOT NULL DEFAULT '{}'::jsonb, -- 예: {"top_ips":true,"trend":false} (키 허용 목록은 서버가 검증)
    list_columns      JSONB       NOT NULL DEFAULT '{}'::jsonb, -- 목록 표시 항목 (영역 3 등에서 사용 예정)
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (theme IN ('LIGHT','DARK')),
    CHECK (dashboard_period IN ('1H','24H','7D'))
);

-- TB_23 stat_event_hourly · 시간별 이벤트 집계 (정규화 이벤트, event_time 기준 정각 단위)
-- 탐지기 프로세스가 끝난 시간을 집계한다 (시간 단위로 지우고 다시 넣어 여러 번 실행해도 같은 결과)
CREATE TABLE IF NOT EXISTS stat_event_hourly (
    bucket_hour     TIMESTAMPTZ NOT NULL,
    target_id       BIGINT      NOT NULL REFERENCES collect_target (target_id),
    event_type_code VARCHAR(50) NOT NULL REFERENCES event_type (event_type_code),
    severity        VARCHAR(10) NOT NULL,           -- 미부여는 'NONE'
    event_count     INTEGER     NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, target_id, event_type_code, severity),
    CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO','NONE'))
);

-- 명세 TB_23 의 raw_log_count 는 이벤트 유형 · 등급과 무관한 값이라 대상별 시간 집계로 따로 둔다
-- (같은 표에 두면 유형 칸에 가짜 값이 필요하고 이벤트 행마다 중복된다)
CREATE TABLE IF NOT EXISTS stat_raw_hourly (
    bucket_hour   TIMESTAMPTZ NOT NULL,
    target_id     BIGINT      NOT NULL REFERENCES collect_target (target_id),
    raw_log_count INTEGER     NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, target_id)
);

-- 시각별 집계 상태 (집계 1행/시각). aggregated_at 이 있는 시각만 조회가 집계를 쓰고 나머지는 원본에서 센다
-- 실패는 fail_count 를 올리고 next_try_at 뒤 다시, dashboard.stat_max_failures 번이면 더 시도하지 않는다
CREATE TABLE IF NOT EXISTS stat_hour_state (
    bucket_hour   TIMESTAMPTZ  PRIMARY KEY,
    aggregated_at TIMESTAMPTZ,                     -- NULL = 아직 · 늦은 이벤트로 다시 집계 대기
    fail_count    INTEGER      NOT NULL DEFAULT 0,
    last_error    VARCHAR(300),
    next_try_at   TIMESTAMPTZ,
    dirty_seen_at TIMESTAMPTZ                      -- 이 시각을 다시 집계하게 한 늦은 이벤트의 가장 늦은 created_at
);

-- 예전 연속 범위 방식의 처리 위치 행은 쓰지 않는다 (집계 행은 상태가 없으므로 원본에서 세다가 백필로 다시 집계된다)
DELETE FROM parse_cursor WHERE name IN ('dashboard_stat', 'dashboard_stat_from');

-- 늦게 들어온 이벤트 찾기 (created_at 범위). 파티션 테이블 부모에 만들면 모든 파티션에 만들어진다
CREATE INDEX IF NOT EXISTS ix_event_created ON normalized_event (created_at);

-- 현재(아직 집계 안 된) 시간의 전체 수집 건수 실시간 조회용. 기존 ix_raw_log_target_time 은 대상별이라 전체 범위에 못 쓴다
CREATE INDEX IF NOT EXISTS ix_raw_log_received ON raw_log (received_at);

-- 설정값 (06 방식: 이미 있는 키는 값을 건드리지 않음)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('dashboard.refresh_sec',         '30',   '대시보드 자동 새로 고침 주기(초). dashboard.refresh_min_sec 보다 작으면 최소값 사용'),
    ('dashboard.refresh_min_sec',     '10',   '대시보드 자동 새로 고침 최소 주기(초)'),
    ('dashboard.stat_backfill_hours', '9600', '시간별 집계를 거슬러 올라가 채우는 최대 시간(시간). 기본 400일 = 로그 보관 기간 전체 (Q5 a)'),
    ('dashboard.stat_lag_sec',        '120',  '정각이 지나고 이 초가 지난 뒤 직전 시간을 집계 (늦게 커밋되는 이벤트 포함)'),
    ('dashboard.stat_timeout_ms',     '5000', '시간별 집계 쿼리 1건 시간 상한(ms). 넘으면 이번 회차를 건너뛰고 다음에 다시'),
    ('dashboard.recent_limit',        '10',   '대시보드 최근 위협 · 최근 경보 표시 건수'),
    ('dashboard.top_limit',           '5',    '대시보드 공격 유형 · 공격 IP 상위 건수'),
    ('dashboard.stat_hours_per_tick', '2',    '탐지기 1회차에 집계하는 최대 시각 수 (백필은 다음 회차에 이어서)'),
    ('dashboard.stat_tick_budget_ms', '3000', '탐지기 1회차의 집계 시간 예산(ms). 넘으면 남은 시각은 다음 회차에'),
    ('dashboard.stat_max_failures',   '3',    '한 시각 집계가 이 횟수만큼 실패하면 더 시도하지 않고 원본에서 센다 (rebuild 로 다시)'),
    ('dashboard.stat_retry_sec',      '60',   '집계 실패 뒤 다시 시도까지 기본 대기(초). 실패할 때마다 2배'),
    ('dashboard.stat_dirty_margin_sec', '600', '늦게 들어온 이벤트를 찾을 때 워터마크 앞으로 겹쳐 보는 시간(초). 커밋 지연 대비'),
    ('dashboard.stat_lock_key',       '5200618', '시간별 집계 · 다시 집계 중복 실행 방지용 advisory lock 키 (detect.advisory_lock_key 와 다르게)'),
    ('dashboard.rebuild_max_days',    '31',   '다시 집계(dashboard-rebuild) 한 번의 최대 범위(일)'),
    ('dashboard.cache_sec',           '10',   '대시보드 결과 캐시 시간(초). 기간 · 계정 가림 여부별로 프로세스 안에서 공유'),
    ('dashboard.max_concurrent',      '4',    '대시보드 동시 계산 최대 수(프로세스당). 넘으면 429')
ON CONFLICT (setting_key) DO NOTHING;

-- Q5 a: 예전 기본값(168시간)을 그대로 쓰는 DB 만 400일로 (관리자가 바꾼 값은 유지)
UPDATE system_setting
   SET setting_value = '9600',
       description = '시간별 집계를 거슬러 올라가 채우는 최대 시간(시간). 기본 400일 = 로그 보관 기간 전체 (Q5 a)'
 WHERE setting_key = 'dashboard.stat_backfill_hours' AND setting_value = '168'::jsonb;

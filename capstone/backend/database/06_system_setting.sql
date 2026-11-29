-- TB_25 system_setting · 시스템 설정값 (키-값 전역 설정)
-- 관련 기능: No 5–8, 15–19 (인증 정책), 219–228 (시스템 설정 화면, 영역 8)
-- 03 번호는 파싱 · 정규화(TB_10, TB_12) 몫으로 비워 둔다.

-- 여러 번 실행해도 안전: 테이블은 없을 때만 만들고, 이미 있는 키는 값을 건드리지 않는다(새 키만 추가).
CREATE TABLE IF NOT EXISTS system_setting (
    setting_key   VARCHAR(100) PRIMARY KEY,          -- 예: log.retention_days
    setting_value JSONB        NOT NULL,             -- 예: 90, "03:00"
    description   VARCHAR(300),
    updated_by    BIGINT       REFERENCES admin_user (user_id),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- 명세서 'system_setting 초기값' 시트 + auth.session_absolute_hours(영역 1 설계 결정, 명세 외 추가)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('log.retention_days',          '90',      '원본 로그 보관 기간(일). 경과 파티션 DROP'),
    ('log.purge_time',              '"03:00"', '보관 기간 경과 로그 삭제 실행 시각'),
    ('auth.session_idle_min',       '30',      '미사용 시 자동 로그아웃(분)'),
    ('auth.session_absolute_hours', '12',      '로그인 후 최대 세션 유지 시간(시간). 활동과 무관하게 만료'),
    ('auth.lock_fail_count',        '5',       '연속 실패 허용 횟수'),
    ('auth.lock_minutes',           '15',      '로그인 제한 시간(분)'),
    ('auth.password_min_length',    '10',      '비밀번호 최소 길이(영문·숫자·특수문자 조합)'),
    ('auth.password_max_length',    '128',     '비밀번호 최대 길이(긴 입력으로 해시 연산을 부풀리는 공격 방지)'),
    ('ui.session_refresh_sec',      '60',      '화면이 세션 만료 시각(/api/auth/me)을 다시 확인하는 주기(초)'),
    ('ui.alert_poll_sec',           '30',      '화면의 미확인 경보 건수 갱신 주기(초)'),
    ('ui.notice_redirect_ms',       '1500',    '안내 문구를 보여 준 뒤 화면을 이동하기까지의 지연(밀리초)'),
    ('collect.syslog_default_port', '514',     'Syslog 수집 대상의 기본 포트'),
    ('detect.default_window_sec',   '300',     '기본 탐지 시간 창'),
    ('detect.default_threshold',    '10',      '기본 탐지 임계 횟수')
ON CONFLICT (setting_key) DO NOTHING;

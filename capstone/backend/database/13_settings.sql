-- 8. 시스템 설정 (영역 8 · 기능정의서 No 213–238)
-- 여러 번 실행해도 안전. 01 ~ 12 다음, 99(권한) 전에 실행한다. psql 변수 app_role 이 필요하다 (init_db.sh 가 넘긴다).

-- ───────────── system_setting 검증 메타데이터 ─────────────
-- 화면의 '고급 설정' 표는 모든 키를 보여 주지만, 메타데이터가 있고 editable 인 키만 바꿀 수 있다 (서버가 검증).
--   value_type: int / bool / string / enum / time(HH:MM) / json
--   min_value · max_value: int 는 값 범위, string 은 글자 수 범위. enum_values: 허용 값 목록
--   editable: 잠금 키 · 프로세스가 시작할 때만 읽거나 바꾸면 처리가 깨질 수 있는 키는 false
ALTER TABLE system_setting ADD COLUMN IF NOT EXISTS value_type  VARCHAR(10);
ALTER TABLE system_setting ADD COLUMN IF NOT EXISTS min_value   NUMERIC;
ALTER TABLE system_setting ADD COLUMN IF NOT EXISTS max_value   NUMERIC;
ALTER TABLE system_setting ADD COLUMN IF NOT EXISTS enum_values JSONB;
ALTER TABLE system_setting ADD COLUMN IF NOT EXISTS editable    BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE system_setting ADD COLUMN IF NOT EXISTS category    VARCHAR(30);

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'system_setting_value_type_check') THEN
        ALTER TABLE system_setting ADD CONSTRAINT system_setting_value_type_check
            CHECK (value_type IS NULL OR value_type IN ('int','bool','string','enum','time','json'));
    END IF;
END $$;

-- 새 설정값 (06 방식: 이미 있는 키는 값을 건드리지 않음)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('system.heartbeat_stale_sec',  '30',      '서비스 상태: 마지막 heartbeat 가 이 초보다 오래되면 비정상'),
    ('system.storage_top_limit',    '10',      '저장 공간 화면에 보여 줄 큰 테이블 수'),
    ('system.audit_value_max_chars', '2000',   '관리자 작업 이력의 변경 전/후 값 표시 최대 글자 수 (넘으면 잘라서 표시)'),
    ('log.purge_lock_key',          '5200719', '보관 기간 정리 중복 실행 방지용 advisory lock 키 (다른 잠금 키와 다르게)'),
    ('log.purge_timeout_ms',        '300000',  '보관 기간 정리 쿼리 1건 시간 상한(ms)'),
    ('log.purge_lock_timeout_ms',   '5000',    '보관 기간 정리가 파티션 하나를 지울 때 테이블 잠금 대기 상한(ms). 넘으면 건너뛰고 나중에 다시'),
    ('log.purge_batch_rows',        '10000',   '기본(DEFAULT) 파티션에서 한 트랜잭션에 지우는 최대 행 수'),
    ('log.purge_retry_min',         '10',      '정리가 덜 끝났을 때(잠금 대기 초과 등) 다시 시도까지 대기(분)'),
    ('log.purge_max_attempts',      '6',       '하루에 정리를 시도하는 최대 횟수 (다 못 끝내면 다음 날)'),
    ('alert.threshold_count_max',   '10000',   '경보 정책 THRESHOLD 의 건수 최대값'),
    ('alert.threshold_window_max_sec', '86400', '경보 정책 THRESHOLD 의 시간 창 최대값(초)'),
    ('log.retention_reduce_delay_days', '7',  '보관 기간을 줄이면 이 일수가 지난 뒤 적용 (그 전에 취소 가능). 이 값을 줄여도 같은 유예')
ON CONFLICT (setting_key) DO NOTHING;

-- 보안점검: 정리 시간 상한 최대값을 300000 으로 낮춤 → 예전 기본값(600000)을 그대로 쓰는 DB 만 맞춘다
UPDATE system_setting SET setting_value = '300000'
 WHERE setting_key = 'log.purge_timeout_ms' AND setting_value = '600000'::jsonb;

-- 모든 키의 메타데이터 (다시 실행하면 같은 값으로 덮어쓴다. 값 setting_value 는 건드리지 않음)
UPDATE system_setting s
   SET value_type = m.vt, min_value = m.lo, max_value = m.hi, enum_values = m.ev, editable = m.ed, category = m.cat
  FROM (VALUES
    -- 인증 (영역 1)
    ('auth.lock_fail_count',          'int', 3, 20, NULL::jsonb, TRUE, 'auth'),
    ('auth.lock_minutes',             'int', 5, 1440, NULL, TRUE, 'auth'),
    ('auth.password_min_length',      'int', 8, 64, NULL, TRUE, 'auth'),
    ('auth.password_max_length',      'int', 64, 1024, NULL, TRUE, 'auth'),
    ('auth.session_idle_min',         'int', 5, 480, NULL, TRUE, 'auth'),
    ('auth.session_absolute_hours',   'int', 1, 72, NULL, TRUE, 'auth'),
    -- 로그 보관 (영역 8)
    ('log.retention_days',            'int', 7, 3650, NULL, TRUE, 'log'),
    ('log.purge_time',                'time', NULL, NULL, NULL, TRUE, 'log'),
    ('log.purge_lock_key',            'int', NULL, NULL, NULL, FALSE, 'log'),
    ('log.purge_timeout_ms',          'int', 10000, 300000, NULL, TRUE, 'log'),
    ('log.purge_lock_timeout_ms',     'int', 100, 60000, NULL, TRUE, 'log'),
    ('log.purge_batch_rows',          'int', 100, 1000000, NULL, TRUE, 'log'),
    ('log.purge_retry_min',           'int', 1, 1440, NULL, TRUE, 'log'),
    ('log.purge_max_attempts',        'int', 1, 48, NULL, TRUE, 'log'),
    ('log.retention_reduce_delay_days', 'int', 1, 90, NULL, TRUE, 'log'),
    -- 수집 (영역 2) — heartbeat 주기는 프로세스 루프 값이라 읽기 전용
    ('collect.dedup_window_min',      'int', 1, 1440, NULL, TRUE, 'collect'),
    ('collect.heartbeat_sec',         'int', NULL, NULL, NULL, FALSE, 'collect'),
    ('collect.heartbeat_stale_sec',   'int', 20, 600, NULL, TRUE, 'collect'),
    ('collect.syslog_default_port',   'int', 1, 65535, NULL, TRUE, 'collect'),
    ('collect.syslog_job_window_min', 'int', 1, 1440, NULL, TRUE, 'collect'),
    ('collect.target_refresh_sec',    'int', 1, 300, NULL, TRUE, 'collect'),
    -- 파싱 (영역 3) — 시간대 · 내부 대상 이름은 바꾸면 해석 · 내부 대상이 달라져 읽기 전용
    ('parse.clock_skew_warn_sec',     'int', 0, 3600, NULL, TRUE, 'parse'),
    ('parse.default_timezone',        'string', NULL, NULL, NULL, FALSE, 'parse'),
    ('parse.heartbeat_sec',           'int', NULL, NULL, NULL, FALSE, 'parse'),
    ('parse.heartbeat_stale_sec',     'int', 20, 600, NULL, TRUE, 'parse'),
    ('parse.regex_timeout_ms',        'int', 10, 10000, NULL, TRUE, 'parse'),
    ('parse.repeat_expand_max',       'int', 1, 1000, NULL, TRUE, 'parse'),
    ('parse.retry_max_rows',          'int', 1, 100000, NULL, TRUE, 'parse'),
    ('parse.rule_refresh_sec',        'int', 1, 3600, NULL, TRUE, 'parse'),
    ('parse.self_target_name',        'string', NULL, NULL, NULL, FALSE, 'parse'),
    ('parse.self_watch_lag_sec',      'int', 0, 600, NULL, TRUE, 'parse'),
    -- 탐지 (영역 5) — 잠금 키 · heartbeat 주기 · 처음 시작 범위는 읽기 전용
    ('detect.advisory_lock_key',      'int', NULL, NULL, NULL, FALSE, 'detect'),
    ('detect.cursor_lag_sec',         'int', 0, 600, NULL, TRUE, 'detect'),
    ('detect.default_threshold',      'int', 1, 100000, NULL, TRUE, 'detect'),
    ('detect.default_window_sec',     'int', 1, 86400, NULL, TRUE, 'detect'),
    ('detect.heartbeat_sec',          'int', NULL, NULL, NULL, FALSE, 'detect'),
    ('detect.in_list_max',            'int', 1, 10000, NULL, TRUE, 'detect'),
    ('detect.match_max_chars',        'int', 64, 100000, NULL, TRUE, 'detect'),
    ('detect.max_threats_per_rule_run', 'int', 1, 10000, NULL, TRUE, 'detect'),
    ('detect.regex_max_len',          'int', 16, 4096, NULL, TRUE, 'detect'),
    ('detect.regex_timeout_max_per_run', 'int', 1, 20, NULL, TRUE, 'detect'),
    ('detect.regex_timeout_ms',       'int', 10, 1000, NULL, TRUE, 'detect'),
    ('detect.rule_conditions_max',    'int', 1, 100, NULL, TRUE, 'detect'),
    ('detect.startup_lookback_min',   'int', NULL, NULL, NULL, FALSE, 'detect'),
    ('detect.suppress_max_sec',       'int', 0, 604800, NULL, TRUE, 'detect'),
    ('detect.time_window_max_sec',    'int', 60, 604800, NULL, TRUE, 'detect'),
    ('detect.window_scan_max',        'int', 100, 1000000, NULL, TRUE, 'detect'),
    -- 경보 정책 범위 (영역 8)
    ('alert.threshold_count_max',     'int', 1, 1000000, NULL, TRUE, 'alert'),
    ('alert.threshold_window_max_sec', 'int', 60, 604800, NULL, TRUE, 'alert'),
    -- 분석 (영역 4) — 사유 · 의견 최대 길이는 DDL 컬럼 길이(500) 이하
    ('analysis.override_comment_max', 'int', 10, 500, NULL, TRUE, 'analysis'),
    ('analysis.override_reason_max',  'int', 10, 500, NULL, TRUE, 'analysis'),
    ('analysis.related_window_hours', 'int', 1, 168, NULL, TRUE, 'analysis'),
    ('analysis.summary_context_types', 'int', 1, 20, NULL, TRUE, 'analysis'),
    ('analysis.summary_scan_max',     'int', 100, 100000, NULL, TRUE, 'analysis'),
    ('analysis.summary_timeout_ms',   'int', 100, 10000, NULL, TRUE, 'analysis'),
    -- 대시보드 (영역 6) — 집계 잠금 키는 읽기 전용
    ('dashboard.cache_sec',           'int', 0, 300, NULL, TRUE, 'dashboard'),
    ('dashboard.max_concurrent',      'int', 1, 32, NULL, TRUE, 'dashboard'),
    ('dashboard.rebuild_max_days',    'int', 1, 400, NULL, TRUE, 'dashboard'),
    ('dashboard.recent_limit',        'int', 1, 100, NULL, TRUE, 'dashboard'),
    ('dashboard.refresh_min_sec',     'int', 5, 300, NULL, TRUE, 'dashboard'),
    ('dashboard.refresh_sec',         'int', 10, 3600, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_backfill_hours', 'int', 24, 87600, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_dirty_margin_sec', 'int', 0, 86400, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_hours_per_tick', 'int', 1, 100, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_lag_sec',        'int', 0, 3600, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_lock_key',       'int', NULL, NULL, NULL, FALSE, 'dashboard'),
    ('dashboard.stat_max_failures',   'int', 1, 20, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_retry_sec',      'int', 1, 86400, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_tick_budget_ms', 'int', 100, 60000, NULL, TRUE, 'dashboard'),
    ('dashboard.stat_timeout_ms',     'int', 100, 600000, NULL, TRUE, 'dashboard'),
    ('dashboard.top_limit',           'int', 1, 50, NULL, TRUE, 'dashboard'),
    -- 보고서 (영역 7) — 글꼴 경로 · 면 번호는 파일을 읽는 값이라 읽기 전용 (.env REPORT_FONT_DIRS 로 제한)
    ('report.font_index',             'int', NULL, NULL, NULL, FALSE, 'report'),
    ('report.font_path',              'string', NULL, NULL, NULL, FALSE, 'report'),
    ('report.font_max_bytes',         'int', 1048576, 209715200, NULL, TRUE, 'report'),
    ('report.max_concurrent',         'int', 1, 16, NULL, TRUE, 'report'),
    ('report.max_live_hours',         'int', 2, 100000, NULL, TRUE, 'report'),
    ('report.max_rows',               'int', 10, 100000, NULL, TRUE, 'report'),
    ('report.preview_cache_sec',      'int', 0, 300, NULL, TRUE, 'report'),
    ('report.preview_max_concurrent', 'int', 1, 16, NULL, TRUE, 'report'),
    ('report.timeout_ms',             'int', 1000, 600000, NULL, TRUE, 'report'),
    ('report.top_limit',              'int', 1, 100, NULL, TRUE, 'report'),
    -- 화면 (전역)
    ('ui.alert_poll_sec',             'int', 5, 3600, NULL, TRUE, 'ui'),
    ('ui.notice_redirect_ms',         'int', 0, 10000, NULL, TRUE, 'ui'),
    ('ui.raw_search_max_days',        'int', 1, 90, NULL, TRUE, 'ui'),
    ('ui.session_refresh_sec',        'int', 10, 3600, NULL, TRUE, 'ui'),
    -- 시스템 (영역 8)
    ('system.heartbeat_stale_sec',    'int', 20, 600, NULL, TRUE, 'system'),
    ('system.storage_top_limit',      'int', 1, 100, NULL, TRUE, 'system'),
    ('system.audit_value_max_chars',  'int', 100, 100000, NULL, TRUE, 'system')
  ) AS m (k, vt, lo, hi, ev, ed, cat)
 WHERE s.setting_key = m.k;
-- (system.heartbeat_stale_sec 최소 20: 가장 긴 heartbeat 주기(읽기 전용 *.heartbeat_sec = 10)보다 커야 한다)
-- (report.max_live_hours 최소 2: 진행 중인 현재 시각 + 집계 지연(stat_lag_sec) 중인 직전 시각은 늘 원본에서 센다)

-- 정수 설정이 실수로 저장된 값(예: 5.0)을 정수로 (같은 값을 다시 저장할 수 없게 되던 문제)
UPDATE system_setting
   SET setting_value = to_jsonb((setting_value #>> '{}')::numeric::bigint)
 WHERE value_type = 'int' AND jsonb_typeof(setting_value) = 'number'
   AND (setting_value #>> '{}') ~ '[.eE]'
   AND (setting_value #>> '{}')::numeric = trunc((setting_value #>> '{}')::numeric);

-- 범위 밖에 남은 정수 값은 범위 안으로 (시험 · 직접 수정이 남긴 값이 계속 쓰이지 않게)
DO $$
DECLARE
    r record;
    v numeric;
BEGIN
    FOR r IN SELECT setting_key, (setting_value #>> '{}')::numeric AS cur, min_value, max_value
               FROM system_setting
              WHERE value_type = 'int' AND jsonb_typeof(setting_value) = 'number'
                AND ((min_value IS NOT NULL AND (setting_value #>> '{}')::numeric < min_value)
                  OR (max_value IS NOT NULL AND (setting_value #>> '{}')::numeric > max_value))
    LOOP
        v := least(greatest(r.cur, coalesce(r.min_value, r.cur)), coalesce(r.max_value, r.cur));
        UPDATE system_setting SET setting_value = to_jsonb(v::bigint), updated_at = now() WHERE setting_key = r.setting_key;
        RAISE NOTICE '설정 % 값 % 이(가) 범위 [%, %] 밖이라 % 로 맞춤', r.setting_key, r.cur, r.min_value, r.max_value, v;
    END LOOP;
END $$;

-- ───────────── 보관 기간 단축 예약 (Q6 a) ─────────────
-- 늘리기는 바로, 줄이기는 log.retention_reduce_delay_days 뒤에 적용 (그 전에 ADMIN 누구나 취소). 정리 작업이 적용한다.
CREATE TABLE IF NOT EXISTS setting_pending_change (
    setting_key  VARCHAR(100) PRIMARY KEY REFERENCES system_setting (setting_key),
    new_value    JSONB        NOT NULL,
    requested_by BIGINT       NOT NULL REFERENCES admin_user (user_id),
    requested_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    effective_at TIMESTAMPTZ  NOT NULL
);

-- 단축 예약 = SIEM 자체 이벤트 siren_retention_reduce (파서 selfwatch 가 admin_audit_log action=RETENTION_REDUCE 에서 만든다)
INSERT INTO event_type (event_type_code, name, log_type_code, attack_type, mitre_technique, default_severity) VALUES
    ('siren_retention_reduce', 'SIEM 로그 보관 기간 단축 예약', 'AUTH', '감사 기능 무력화', 'T1070', 'HIGH')
ON CONFLICT (event_type_code) DO NOTHING;

-- 탐지 규칙 (08 · 09 시드 방식: 같은 이름이 있으면 넣지 않음). 예약 1건마다 위협 → 경보
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, severity, suppress_sec, mitre_technique, is_active)
SELECT 'SIEM 로그 보관 기간 단축', '관리자가 로그 보관 기간을 줄이는 예약을 했다 (증적 삭제 시도일 수 있음)', 'CONDITION', 'AUTH',
       'siren_retention_reduce', '{"all":[]}', NULL, 'HIGH', 0, 'T1070', TRUE
 WHERE NOT EXISTS (SELECT 1 FROM detection_rule WHERE name = 'SIEM 로그 보관 기간 단축' AND deleted_at IS NULL);

-- ───────────── 화면 설정 (TB_22): 테마 light/dark/system (기본 system) ─────────────
-- 처음 한 번만: 예전 CHECK(LIGHT/DARK) 일 때 기본값 DARK 로 들어간 행(테마 화면이 없어 사용자가 고른 값이 아님)을 SYSTEM 으로
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'user_preference_theme_check' AND pg_get_constraintdef(oid) LIKE '%SYSTEM%') THEN
        ALTER TABLE user_preference DROP CONSTRAINT IF EXISTS user_preference_theme_check;
        UPDATE user_preference SET theme = 'SYSTEM' WHERE theme = 'DARK';
        ALTER TABLE user_preference ADD CONSTRAINT user_preference_theme_check CHECK (theme IN ('LIGHT','DARK','SYSTEM'));
    END IF;
END $$;
ALTER TABLE user_preference ALTER COLUMN theme SET DEFAULT 'SYSTEM';

-- ───────────── 보관 기간 정리 (No 222–224) ─────────────
-- 월 파티션 DROP 은 소유자 권한이 필요해서 소유자 롤(이 파일을 실행하는 siren_db)의 SECURITY DEFINER 함수로 둔다.
-- 대상: raw_log(received_at) · normalized_event(event_time) · parse_result(created_at) 의 월 파티션 중 범위 끝이 cutoff 이하인 것.
-- search_path 는 pg_catalog 가 맨 앞(안전한 순서)이라, 함수가 만들고 · 지우고 · 읽는 객체는 모두 public. 으로 쓴다
-- (이름만 쓰면 CREATE TABLE 이 pg_catalog 에 만들려다 권한 오류가 난다).
-- 보안점검: 한 트랜잭션에 몰아 지우면 부모 테이블 AccessExclusiveLock 이 커밋까지 남아 수집 · 파싱 · 탐지가 멈춘다
--   → 함수는 대상 하나만 처리하고, 앱(services.retention)이 호출마다 lock_timeout 을 걸고 바로 커밋한다.
--   DETACH PARTITION ... CONCURRENTLY 는 트랜잭션 블록 · 함수 안에서 못 쓰고 소유자 권한이 필요해 쓰지 않는다
--   (앱 롤은 소유자가 아니다). 대신 파티션 하나 = 짧은 트랜잭션 하나.
-- 기본(DEFAULT) 파티션은 지우지 않고 cutoff 이전 행만 배치로 DELETE.
-- threat_event_link 는 normalized_event 를 FK 로 참조하지 않아(애플리케이션 보장) DROP 이 막히지 않는다. 연결 행은 탐지 근거로 남긴다.
DROP FUNCTION IF EXISTS purge_partitions(timestamptz, boolean);   -- 예전(한 번에 모두) 방식

-- cutoff 하한 검사: now() − max(7, log.retention_days) 일보다 최근이면 거절 (앱이 잘못 계산해도 DB 가 막는다)
CREATE OR REPLACE FUNCTION purge_check_cutoff(cutoff timestamptz)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    days int;
BEGIN
    SELECT CASE WHEN jsonb_typeof(setting_value) = 'number' THEN (setting_value #>> '{}')::int END INTO days
      FROM public.system_setting WHERE setting_key = 'log.retention_days';
    days := greatest(7, coalesce(days, 7));
    IF cutoff IS NULL OR cutoff > now() - make_interval(days => days) THEN
        RAISE EXCEPTION 'purge cutoff % is newer than now() - % days', cutoff, days;
    END IF;
END $$;

-- 지울 대상 목록 (읽기만): 파티션은 행 수와 함께, DEFAULT 파티션은 cutoff 이전 행 수 (upper_bound NULL)
CREATE OR REPLACE FUNCTION purge_targets(cutoff timestamptz)
RETURNS TABLE (parent text, partition_name text, upper_bound timestamptz, row_count bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    r   record;
    ub  timestamptz;
    n   bigint;
    col text;
BEGIN
    PERFORM public.purge_check_cutoff(cutoff);
    FOR r IN
        SELECT p.relname::text AS par, c.relname::text AS part, pg_get_expr(c.relpartbound, c.oid) AS b
          FROM pg_inherits i
          JOIN pg_class p ON p.oid = i.inhparent
          JOIN pg_class c ON c.oid = i.inhrelid
         WHERE p.relname IN ('raw_log', 'normalized_event', 'parse_result')
           AND p.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
         ORDER BY 1, 2
    LOOP
        col := CASE r.par WHEN 'raw_log' THEN 'received_at' WHEN 'normalized_event' THEN 'event_time' ELSE 'created_at' END;
        IF r.b = 'DEFAULT' THEN
            EXECUTE format('SELECT count(*) FROM public.%I WHERE %I < $1', r.part, col) INTO n USING cutoff;
            IF n > 0 THEN
                parent := r.par; partition_name := r.part; upper_bound := NULL; row_count := n;
                RETURN NEXT;
            END IF;
            CONTINUE;
        END IF;
        ub := substring(r.b FROM 'TO \(''([^'']+)''\)')::timestamptz;
        CONTINUE WHEN ub IS NULL OR ub > cutoff;
        EXECUTE format('SELECT count(*) FROM public.%I', r.part) INTO n;
        parent := r.par; partition_name := r.part; upper_bound := ub; row_count := n;
        RETURN NEXT;
    END LOOP;
END $$;

-- 파티션 하나 DROP (다시 검증). 반환: 지운 행 수
CREATE OR REPLACE FUNCTION purge_drop_partition(part text, cutoff timestamptz)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    b  text;
    ub timestamptz;
    n  bigint;
BEGIN
    PERFORM public.purge_check_cutoff(cutoff);
    SELECT pg_get_expr(c.relpartbound, c.oid) INTO b
      FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhparent JOIN pg_class c ON c.oid = i.inhrelid
     WHERE c.relname = part AND p.relname IN ('raw_log', 'normalized_event', 'parse_result')
       AND p.relnamespace = 'public'::regnamespace AND c.relkind = 'r';
    IF b IS NULL OR b = 'DEFAULT' THEN
        RAISE EXCEPTION 'not a droppable log partition: %', part;
    END IF;
    ub := substring(b FROM 'TO \(''([^'']+)''\)')::timestamptz;
    IF ub IS NULL OR ub > cutoff THEN
        RAISE EXCEPTION 'partition % is not entirely older than %', part, cutoff;
    END IF;
    EXECUTE format('SELECT count(*) FROM public.%I', part) INTO n;
    EXECUTE format('DROP TABLE public.%I', part);
    RETURN n;
END $$;

-- DEFAULT 파티션에서 cutoff 이전 행을 batch 행까지 DELETE. 반환: 지운 행 수 (0 이면 끝)
CREATE OR REPLACE FUNCTION purge_default_batch(parent text, cutoff timestamptz, batch int)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    col  text;
    part text;
    n    bigint;
BEGIN
    PERFORM public.purge_check_cutoff(cutoff);
    col := CASE parent WHEN 'raw_log' THEN 'received_at' WHEN 'normalized_event' THEN 'event_time'
                       WHEN 'parse_result' THEN 'created_at' END;
    IF col IS NULL OR batch IS NULL OR batch < 1 OR batch > 1000000 THEN
        RAISE EXCEPTION 'bad purge_default_batch arguments';
    END IF;
    part := parent || '_default';
    EXECUTE format('DELETE FROM public.%I WHERE ctid IN (SELECT ctid FROM public.%I WHERE %I < $1 LIMIT $2)', part, part, col)
      USING cutoff, batch;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;

-- 지난 달 로그 백필 · 정리 시험용: 세 테이블 중 하나에 그달 파티션을 만든다 (이미 있으면 아무것도 안 함). 지금 ±24개월만
CREATE OR REPLACE FUNCTION create_month_partition(parent text, month date)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    m    date := date_trunc('month', month)::date;
    name text;
BEGIN
    IF parent NOT IN ('raw_log', 'normalized_event', 'parse_result') THEN
        RAISE EXCEPTION 'unsupported parent: %', parent;
    END IF;
    IF m < (date_trunc('month', now()) - interval '24 months')::date
       OR m > (date_trunc('month', now()) + interval '24 months')::date THEN
        RAISE EXCEPTION 'month % is outside now() +- 24 months', m;
    END IF;
    name := format('%s_%s', parent, to_char(m, 'YYYY_MM'));
    IF to_regclass(format('public.%I', name)) IS NULL THEN
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)', name, parent,
                       (m::timestamp AT TIME ZONE 'UTC'), ((m + interval '1 month')::timestamp AT TIME ZONE 'UTC'));
    END IF;
    RETURN name;
END $$;

REVOKE EXECUTE ON FUNCTION purge_check_cutoff(timestamptz) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION purge_targets(timestamptz) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION purge_drop_partition(text, timestamptz) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION purge_default_batch(text, timestamptz, int) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION create_month_partition(text, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_targets(timestamptz) TO :"app_role";
GRANT EXECUTE ON FUNCTION purge_drop_partition(text, timestamptz) TO :"app_role";
GRANT EXECUTE ON FUNCTION purge_default_batch(text, timestamptz, int) TO :"app_role";
GRANT EXECUTE ON FUNCTION create_month_partition(text, date) TO :"app_role";

-- 보안점검: SECURITY DEFINER 함수 이름 앞에 끼어들 객체를 아무나 public 에 만들지 못하게 (여러 번 실행해도 안전).
-- public 스키마 소유자(보통 postgres)만 바꿀 수 있다. 이 파일을 실행하는 롤이 소유자가 아니면 안내만 남긴다 →
--   sudo -u postgres psql -d <DB> -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO siren_db;"
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'public' AND pg_has_role(nspowner, 'USAGE')) THEN
        EXECUTE format('GRANT CREATE ON SCHEMA public TO %I', current_user);
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    ELSE
        RAISE NOTICE 'public 스키마 CREATE 권한 회수는 스키마 소유자가 해야 합니다 (13_settings.sql 주석 참고)';
    END IF;
END $$;

-- 2. 로그 수집 관리 (WBS 2) · 수집기 선행 객체
-- 여러 번 실행해도 안전 (IF NOT EXISTS · CREATE OR REPLACE · ON CONFLICT DO NOTHING).
-- 적용 후 99_grants 를 다시 실행한다 (새 DEFAULT 파티션 권한). init_db.sh 의 ALL 순서가 이를 보장.

-- 명세서 '시간 기준': 파티션 경계는 UTC
SET TimeZone = 'UTC';

-- TB_06: 활성 SYSLOG 대상은 IP 당 1개 (수집기가 출발지 IP 로 대상을 식별)
CREATE UNIQUE INDEX IF NOT EXISTS uq_collect_target_syslog_ip ON collect_target (ip_address)
    WHERE collect_method = 'SYSLOG' AND is_active AND deleted_at IS NULL;

-- TB_07: 같은 파일(SHA-256) 동시 업로드 방지. 웹은 위반을 409 로 처리
CREATE UNIQUE INDEX IF NOT EXISTS uq_upload_file_sha256 ON upload_file (sha256);

-- TB_26: 수집기 상태 JSON(service_status COLLECTOR)이 300자를 넘을 수 있어 TEXT 로 (이미 TEXT 면 변화 없음)
ALTER TABLE service_status ALTER COLUMN message TYPE TEXT;

-- 월 파티션이 없는 시각의 행을 받는 DEFAULT 파티션 (파티션 누락으로 INSERT 가 실패하지 않도록)
CREATE TABLE IF NOT EXISTS raw_log_default PARTITION OF raw_log DEFAULT;
CREATE TABLE IF NOT EXISTS normalized_event_default PARTITION OF normalized_event DEFAULT;

-- 이번 달부터 months_ahead 개월 뒤까지 raw_log · normalized_event 월 파티션을 만든다 (이름 규칙은 04 와 같음).
-- DEFAULT 파티션에 해당 월 행이 이미 있으면 임시 테이블로 옮긴 뒤 파티션을 만들고 다시 넣는다 (같은 트랜잭션).
-- 소유자 롤로 실행:  SELECT ensure_partitions(2);
CREATE OR REPLACE FUNCTION ensure_partitions(months_ahead int)
RETURNS void
LANGUAGE plpgsql
SET TimeZone = 'UTC'
SET search_path = public, pg_temp
AS $$
DECLARE
    m    date;
    t    record;
    part text;
BEGIN
    FOR m IN SELECT generate_series(date_trunc('month', now()),
                                    date_trunc('month', now()) + make_interval(months => months_ahead),
                                    interval '1 month')::date LOOP
        FOR t IN SELECT * FROM (VALUES ('raw_log', 'received_at'), ('normalized_event', 'event_time')) AS v (tbl, col) LOOP
            part := format('%s_%s', t.tbl, to_char(m, 'YYYY_MM'));
            CONTINUE WHEN to_regclass(quote_ident(part)) IS NOT NULL;

            EXECUTE format('CREATE TEMP TABLE ensure_partitions_move (LIKE %I)', t.tbl);
            EXECUTE format('WITH moved AS (DELETE FROM %I WHERE %I >= %L AND %I < %L RETURNING *) '
                           'INSERT INTO ensure_partitions_move SELECT * FROM moved',
                           t.tbl || '_default', t.col, m, t.col, (m + interval '1 month')::date);
            EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                           part, t.tbl, m, (m + interval '1 month')::date);
            EXECUTE format('INSERT INTO %I SELECT * FROM ensure_partitions_move', t.tbl);
            DROP TABLE ensure_partitions_move;
        END LOOP;
    END LOOP;
END $$;

-- 소유자만 실행 (기본 PUBLIC 실행 권한 회수. CREATE OR REPLACE 뒤에 다시 실행해도 안전)
REVOKE EXECUTE ON FUNCTION ensure_partitions(int) FROM PUBLIC;

-- 지금 기준 2개월 앞까지 확인 (04 초기분이 있으면 아무것도 하지 않음)
SELECT ensure_partitions(2);

-- 수집기 설정값 (06 과 같은 방식: 이미 있는 키는 값을 건드리지 않음)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('collect.syslog_job_window_min', '60', 'Syslog 수집 이력 구간(분, 1~1440). KST 자정 기준으로 자름. 바꾸면 다음 구간부터 적용'),
    ('collect.dedup_window_min',      '10', '파일 업로드·REST 수집의 중복 판단 범위(분). Syslog에는 적용하지 않음'),
    ('collect.target_refresh_sec',    '10', '수집기가 수집 대상 목록을 다시 읽는 주기(초)'),
    ('collect.heartbeat_sec',         '10', '수집기 상태(service_status COLLECTOR) 갱신 주기(초)'),
    ('collect.heartbeat_stale_sec',   '30', '이 시간(초) 동안 수집기 상태 갱신이 없으면 화면에서 중지로 표시')
ON CONFLICT (setting_key) DO NOTHING;

-- 설명 변경(Syslog 중복 제거 미적용)을 이미 시드된 DB 에도 반영 (재실행 안전)
UPDATE system_setting SET description = '파일 업로드·REST 수집의 중복 판단 범위(분). Syslog에는 적용하지 않음'
 WHERE setting_key = 'collect.dedup_window_min';

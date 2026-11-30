-- 7. 보고서 관리 (영역 7 · 기능정의서 No 187–212)
-- 여러 번 실행해도 안전. 01 · 06 다음, 99(권한) 전에 실행한다.

-- TB_24 report · 보고서 생성 이력 (조건만 저장)
-- 설계 결정 Q2: 파일은 서버에 남기지 않고 요청 때 만들어 바로 내려 준다. 다시 내려받기는 이 조건으로 다시 만든다.
--   → file_path · file_size 는 명세 호환을 위해 두지만 항상 NULL.
-- report_kind: 명세 SECURITY_STATUS/THREAT_ANALYSIS 에 COMBINED(두 분류 항목을 모두 고른 종합 보고서) 추가.
-- status: 생성은 동기라 DONE/FAIL 만 쓴다 (명세의 RUNNING 은 남겨 둠). title 은 명세 외 추가(목록 표시용).
CREATE TABLE IF NOT EXISTS report (
    report_id   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    report_kind VARCHAR(20)  NOT NULL,
    title       VARCHAR(200) NOT NULL,
    period_type VARCHAR(10)  NOT NULL,
    start_date  DATE         NOT NULL,
    end_date    DATE         NOT NULL,
    items       JSONB        NOT NULL,             -- 예: ["EVENT_STATS","TOP_IPS"] (서버 허용 목록)
    file_format VARCHAR(5)   NOT NULL,
    file_path   VARCHAR(500),                      -- 사용 안 함 (NULL)
    file_size   BIGINT,                            -- 사용 안 함 (NULL)
    status      VARCHAR(10)  NOT NULL DEFAULT 'DONE',
    created_by  BIGINT       NOT NULL REFERENCES admin_user (user_id),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CHECK (report_kind IN ('SECURITY_STATUS','THREAT_ANALYSIS','COMBINED')),
    CHECK (period_type IN ('DAILY','WEEKLY','MONTHLY')),
    CHECK (file_format IN ('PDF','CSV')),
    CHECK (status IN ('RUNNING','DONE','FAIL')),
    CHECK (end_date >= start_date)
);

CREATE INDEX IF NOT EXISTS ix_report_created ON report (created_at DESC);

-- 설정값 (06 방식: 이미 있는 키는 값을 건드리지 않음)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('report.font_path',      '"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"',
     'PDF 보고서 한글 글꼴 파일 (TTF · OTF · TTC). 없으면 PDF 생성이 오류'),
    ('report.font_index',     '1',     'report.font_path 가 TTC(글꼴 모음)일 때 쓸 면 번호. Noto Sans CJK 는 1 = KR'),
    ('report.top_limit',      '10',    '보고서 공격 IP 상위 건수'),
    ('report.max_concurrent', '2',     '보고서 생성 · 다시 내려받기 동시 최대 수(프로세스당). 사용자당은 1건. 넘으면 429'),
    ('report.timeout_ms',     '30000', '보고서 1건(미리 보기 · 생성 · 다시 내려받기) 전체 쿼리 시간 예산(ms). 넘으면 503'),
    ('report.max_rows',       '1000',  '보고서 목록형 항목(수집 대상 · 공격 유형)의 최대 행 수'),
    ('report.preview_max_concurrent', '2', '보고서 미리 보기 동시 계산 최대 수(프로세스당, 생성과 별도). 사용자당은 1건'),
    ('report.preview_cache_sec', '10',  '보고서 미리 보기 결과 캐시 시간(초, 같은 조건)'),
    ('report.max_live_hours', '48',    '시간별 집계가 없어 원본에서 셀 시간이 이보다 많으면 503 (집계가 따라잡을 때까지)'),
    ('report.font_max_bytes', '52428800', 'report.font_path 글꼴 파일 최대 크기(byte)')
ON CONFLICT (setting_key) DO NOTHING;

-- 보안점검: 시간 상한은 쿼리 1건이 아니라 보고서 1건 전체 (이미 적용된 DB 의 설명도 바꾼다)
UPDATE system_setting SET description = '보고서 1건(미리 보기 · 생성 · 다시 내려받기) 전체 쿼리 시간 예산(ms). 넘으면 503'
 WHERE setting_key = 'report.timeout_ms';

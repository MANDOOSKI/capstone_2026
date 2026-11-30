-- 5. 보안 위협 탐지 및 경보 관리 · 보강 (영역 5, 보안점검 M2 · D2 · D3 · D5 · M1 · M3 · H1)
-- 여러 번 실행해도 안전. 05 · 06 · 08(parse_cursor) 다음에 실행한다.
-- 탐지 엔진은 별도 프로세스(python -m detector)로 돌고, 처리 위치는 parse_cursor 의 'detector' 행에 둔다 (08 테이블 재사용).

-- 시드 원본 상태: 관리자가 한 번도 손대지 않은 규칙 (수정 시 version+1, 켜기/끄기 · 삭제 시 updated_by · updated_at 이 바뀜)
-- 이런 규칙만 바꿔서, 관리자가 일부러 끄거나 고친 설정을 다시 실행해도 덮어쓰지 않는다.

-- M2: 감사 기능 무력화 탐지(T1562)가 기본으로 꺼져 있던 것을 켠다
UPDATE detection_rule SET is_active = TRUE
 WHERE name = '감사 로그 설정 변경 · 서비스 중지' AND NOT is_active
   AND version = 1 AND updated_by IS NULL AND updated_at = created_at AND deleted_at IS NULL;

-- D2: 같은 그룹 키의 경보 폭주 방지 — 중복 억제 0초인 조건 기반 시드 규칙을 120초로
UPDATE detection_rule SET suppress_sec = 120
 WHERE name IN ('sudo root 셸 실행', '사용자 계정 생성 · 삭제 · 권한 변경', '감사 로그 설정 변경 · 서비스 중지') AND suppress_sec = 0
   AND version = 1 AND updated_by IS NULL AND updated_at = created_at AND deleted_at IS NULL;

-- 설정값 (06 방식: 이미 있는 키는 값을 건드리지 않음)
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('detect.startup_lookback_min', '60',      '탐지기가 처음 시작할 때(처리 위치가 없을 때) 다시 확인할 과거 범위(분)'),
    ('detect.advisory_lock_key',    '5200517', '탐지 실행 중복 방지용 PostgreSQL advisory lock 키 (같은 DB 를 쓰는 다른 기능과 겹치지 않는 정수)'),
    ('detect.cursor_lag_sec',       '10',      '만든 지 이 초가 지난 정규화 이벤트만 탐지 (커밋이 늦은 낮은 번호 이벤트 누락 방지)'),
    ('detect.match_max_chars',      '1024',    '조건의 contains · regex 가 검사하는 필드 값 앞부분 길이(글자). 정규식 비용 상한'),
    ('detect.time_window_max_sec',  '86400',   '탐지 규칙 시간 창 최대값(초). 규칙 등록 · 수정 시 검증'),
    ('detect.suppress_max_sec',     '86400',   '탐지 규칙 중복 억제 시간 최대값(초). 규칙 등록 · 수정 시 검증'),
    ('detect.rule_conditions_max',  '20',      '탐지 규칙 하나의 조건 최대 개수. 규칙 등록 · 수정 시 검증'),
    ('detect.in_list_max',          '200',     '탐지 조건 in 연산자 값 목록 최대 개수. 규칙 등록 · 수정 시 검증'),
    ('detect.regex_max_len',        '256',     '탐지 조건 정규식 최대 길이(글자). 규칙 등록 · 수정 시 검증'),
    ('detect.heartbeat_sec',        '10',      '탐지기 상태(service_status DETECTOR) 갱신 주기(초)'),
    ('detect.max_threats_per_rule_run', '50',    '탐지 1회 실행에서 규칙 하나가 만드는 위협 이벤트 · 경보 최대 수 (넘으면 경고 후 건너뜀)'),
    ('detect.window_scan_max',      '10000',   '반복 행위 규칙에 조건 · 예외가 있을 때 그룹 키별로 읽는 시간 창 이벤트 최대 수'),
    ('detect.regex_timeout_ms',     '100',     '탐지 조건 정규식 1회 실행 시간 상한(ms). 넘으면 불일치로 처리'),
    ('detect.regex_timeout_max_per_run', '3',  '탐지 1회 실행에서 규칙 하나의 정규식 시간 초과가 이 횟수를 넘으면 그 실행 동안 규칙을 건너뜀')
ON CONFLICT (setting_key) DO NOTHING;

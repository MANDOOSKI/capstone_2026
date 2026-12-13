-- 3. 로그 조회 · 파싱 · 정규화 (WBS 3 · 기능정의서 No 55–85) · 파서(python -m parser) 선행 객체
-- 여러 번 실행해도 안전 (IF NOT EXISTS · CREATE OR REPLACE · ON CONFLICT).
-- 07 다음에 실행하고, 적용 후 99_grants 를 다시 실행한다 (새 테이블 · 파티션 권한). init_db.sh 의 ALL 순서가 이를 보장.
-- 주의: ensure_partitions() 를 parse_result 까지 다루도록 다시 정의한다. 07 만 단독으로 다시 실행하면
--       예전(raw_log · normalized_event 만) 정의로 돌아가므로 07 뒤에는 08 도 함께 실행할 것.

-- 명세서 '시간 기준': 파티션 경계는 UTC
SET TimeZone = 'UTC';

-- ───────────── 이벤트 유형 (TB_11) ─────────────
-- 새 유형: 이미 있으면 이름 · 공격 유형 · ATT&CK · 기본 등급을 갱신
INSERT INTO event_type (event_type_code, name, log_type_code, attack_type, mitre_technique, default_severity) VALUES
    ('ssh_invalid_user',     'SSH 없는 계정 접근',     'AUTH',    NULL,                NULL,        'INFO'),
    ('pam_auth_failure',     'PAM 인증 실패',          'AUTH',    NULL,                NULL,        'INFO'),
    ('fw_blocked',           '방화벽 차단',            'NETWORK', '네트워크 차단',     NULL,        'LOW'),
    ('password_changed',     '비밀번호 변경',          'SYSTEM',  '계정 조작',         'T1098',     'LOW'),
    ('group_changed',        '그룹 변경',              'SYSTEM',  '계정 권한 변경',    'T1098',     'MEDIUM'),
    ('http_access',          'HTTP 접근',              'WEB',     NULL,                NULL,        'INFO'),
    ('syslog_generic',       '일반 Syslog',            'SYSTEM',  NULL,                NULL,        'INFO'),
    ('siren_login_success',  'SIEM 로그인 성공',       'AUTH',    NULL,                NULL,        'INFO'),
    ('siren_login_failed',   'SIEM 로그인 실패',       'AUTH',    'SIEM 반복 인증 시도', 'T1110',   'LOW'),
    ('siren_account_locked', 'SIEM 계정 잠금',         'AUTH',    'SIEM 반복 인증 시도', 'T1110',   'MEDIUM'),
    ('siren_logout',         'SIEM 로그아웃',          'AUTH',    NULL,                NULL,        'INFO'),
    ('siren_admin_action',   'SIEM 관리자 작업',       'AUTH',    NULL,                NULL,        'INFO')
ON CONFLICT (event_type_code) DO UPDATE
   SET name = EXCLUDED.name, attack_type = EXCLUDED.attack_type,
       mitre_technique = EXCLUDED.mitre_technique, default_severity = EXCLUDED.default_severity;

-- 기존 유형(04): 비어 있는 값만 채운다 (화면에서 바꾼 값은 유지)
UPDATE event_type e
   SET attack_type      = COALESCE(e.attack_type, v.attack_type),
       mitre_technique  = COALESCE(e.mitre_technique, v.mitre_technique),
       default_severity = COALESCE(e.default_severity, v.default_severity)
  FROM (VALUES
    ('ssh_auth_failed',    'SSH 반복 인증 시도', 'T1110',     'LOW'),
    ('ssh_login_success',  NULL,                 'T1078',     'INFO'),
    ('sudo_exec',          '권한 상승',          'T1548.003', 'LOW'),
    ('user_created',       '계정 생성',          'T1136',     'MEDIUM'),
    ('user_deleted',       '계정 삭제',          'T1531',     'MEDIUM'),
    ('usermod',            '계정 권한 변경',     'T1098',     'MEDIUM'),
    ('auditd_stopped',     '감사 기능 무력화',   'T1562.001', 'HIGH'),
    ('audit_rule_changed', '감사 기능 무력화',   'T1562.001', 'MEDIUM'),
    ('http_403',           '웹 경로 탐색',       'T1595.003', 'LOW')
  ) AS v (code, attack_type, mitre_technique, default_severity)
 WHERE e.event_type_code = v.code;

-- ───────────── TB_10 parse_rule · 파싱 규칙 ─────────────
-- 적용 대상: Syslog 헤더가 있으면 헤더 program 이 program_pattern 에 fullmatch 하는 규칙만 헤더 뒤 본문에,
--           헤더가 없으면(업로드 파일) program_pattern 이 NULL 인 규칙만 원문에 적용 (원문 중간 문자열로 위조 방지).
-- 활성 규칙을 priority 오름차순으로 match_pattern 을 본문 시작에 고정(re.match, 앞 PARSE_MATCH_MAX_BYTES 글자)해
-- 대 보고, 처음 맞은 규칙의 extract_pattern named group 을 필드로 쓴다. group 'time' = 발생 시각(time_format, 'EPOCH' = 유닉스 초).
-- field_mapping: {"group":"source_ip|dest_ip|dest_port|user_account|host_name"}, 매핑 안 된 group 은 extra.
--   지시어 "_kv":"<group>" (key=value 목록 풀기), "_event_type":"siren_{event}" (event_type_code NULL 일 때 유형 만들기)
CREATE TABLE IF NOT EXISTS parse_rule (
    parse_rule_id   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            VARCHAR(100) NOT NULL UNIQUE,             -- 예: sshd Failed password
    program_pattern TEXT,                                     -- 헤더 program 정규식(fullmatch). NULL = 헤더 없는 원문 전용
    category        VARCHAR(30)  NOT NULL,                    -- SSH_AUTH/SYSTEM_EVENT/ACCOUNT_CHANGE/NETWORK_FW/WEB_ACCESS/SIEM_AUDIT
    log_type_code   VARCHAR(20)  NOT NULL REFERENCES log_type (log_type_code),
    match_pattern   TEXT         NOT NULL,                    -- 이 규칙을 적용할지 판단하는 정규식 (No 75–76)
    extract_pattern TEXT         NOT NULL,                    -- (?P<src_ip>...) 형태의 named group
    field_mapping   JSONB        NOT NULL,                    -- 예: {"src_ip":"source_ip","user":"user_account"}
    event_type_code VARCHAR(50)  REFERENCES event_type (event_type_code),   -- NULL 이면 원문에서 추출
    time_format     VARCHAR(50),                              -- 예: %d/%b/%Y:%H:%M:%S %z. NULL 이면 자동 판별
    priority        SMALLINT     NOT NULL DEFAULT 100,        -- 작을수록 먼저 시도
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- 08 을 이미 적용한 DB 에 다시 실행할 때 (위 CREATE 는 건너뛰어짐)
ALTER TABLE parse_rule ADD COLUMN IF NOT EXISTS program_pattern TEXT;
-- 웹(파싱 규칙 관리)에서 만들거나 고친 규칙. 시드(08 · 15 · 16 …)를 다시 실행해도 이 규칙의 내용은 덮어쓰지 않는다
ALTER TABLE parse_rule ADD COLUMN IF NOT EXISTS is_custom BOOLEAN NOT NULL DEFAULT FALSE;
-- 시드(SQL)로 들어온 규칙. 웹에서 만든 규칙은 FALSE. 시드 규칙은 이름을 바꿀 수 없다(시드가 이름으로 같은 규칙을 찾으므로)
ALTER TABLE parse_rule ADD COLUMN IF NOT EXISTS is_seed BOOLEAN NOT NULL DEFAULT TRUE;

-- ───────────── TB_12 parse_result · 파싱 결과 (월 단위 RANGE 파티션, 재시도마다 행 추가) ─────────────
CREATE TABLE IF NOT EXISTS parse_result (
    parse_result_id BIGSERIAL    NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),      -- 파티션 키
    raw_log_id      BIGINT       NOT NULL,                    -- raw_log 파티션 참조(애플리케이션 보장)
    raw_received_at TIMESTAMPTZ  NOT NULL,                    -- raw_log 조회 시 파티션 프루닝용
    parse_rule_id   BIGINT       REFERENCES parse_rule (parse_rule_id),   -- 일치 규칙 없으면 NULL
    status          VARCHAR(10)  NOT NULL,                    -- SUCCESS/FAIL
    fail_reason     VARCHAR(200),                             -- NO_MATCHING_RULE/TIME_FORMAT/MISSING_FIELD/BAD_EVENT_TYPE/PARSER_ERROR: 설명
    attempt_no      SMALLINT     NOT NULL DEFAULT 1,          -- 시도 회차
    PRIMARY KEY (parse_result_id, created_at),
    CHECK (status IN ('SUCCESS','FAIL')),
    CHECK (attempt_no >= 1)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS parse_result_default PARTITION OF parse_result DEFAULT;

CREATE INDEX IF NOT EXISTS ix_parse_result_raw  ON parse_result (raw_log_id, raw_received_at);
CREATE INDEX IF NOT EXISTS ix_parse_result_fail ON parse_result (created_at DESC) WHERE status = 'FAIL';

-- TB_13: 원본 로그 상세 화면이 그 원본에서 나온 정규화 이벤트를 찾을 때 (부모에 만들면 각 파티션에 전파)
CREATE INDEX IF NOT EXISTS ix_normalized_event_raw ON normalized_event (raw_log_id, raw_received_at);

-- ───────────── 월 파티션 함수 확장 (07 정의 + parse_result) ─────────────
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
        FOR t IN SELECT * FROM (VALUES ('raw_log', 'received_at'), ('normalized_event', 'event_time'),
                                       ('parse_result', 'created_at')) AS v (tbl, col) LOOP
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

-- 소유자만 실행 (CREATE OR REPLACE 는 권한을 유지하지만, 처음 만드는 DB 를 위해 다시 회수)
REVOKE EXECUTE ON FUNCTION ensure_partitions(int) FROM PUBLIC;

SELECT ensure_partitions(2);

-- ───────────── 기본 파싱 규칙 ─────────────
-- 다시 실행하면 같은 이름의 규칙 내용을 갱신한다 (사용 여부 is_active 는 유지)
INSERT INTO parse_rule (name, category, log_type_code, priority, event_type_code, time_format,
                        match_pattern, extract_pattern, field_mapping, program_pattern) VALUES
    ('sshd 인증 실패 (Failed password)', 'SSH_AUTH', 'AUTH', 10, 'ssh_auth_failed', NULL,
     $p$^(?:message repeated \d{1,6} times: \[ )?Failed (?:password|publickey|none|keyboard-interactive(?:/pam)?) for $p$,
     $p$^(?:message repeated (?P<repeat>\d{1,6}) times: \[ )?Failed (?P<auth_method>\S{1,40}) for (?:(?P<invalid_user>invalid user) )?(?P<user>\S{0,8192})(?: from (?P<src_ip>[0-9A-Fa-f.:]{1,45}) port (?P<src_port>\d{1,10})|$)$p$,
     '{"user": "user_account", "src_ip": "source_ip"}',
     $p$sshd(?:-session)?$p$),
    ('sshd 존재하지 않는 사용자 (Invalid user)', 'SSH_AUTH', 'AUTH', 11, 'ssh_invalid_user', NULL,
     $p$^Invalid user $p$,
     $p$^Invalid user (?P<user>\S{0,8192})(?: from (?P<src_ip>[0-9A-Fa-f.:]{1,45})(?: port (?P<src_port>\d{1,10}))?|$)$p$,
     '{"user": "user_account", "src_ip": "source_ip"}',
     $p$sshd(?:-session)?$p$),
    ('sshd PAM 인증 실패', 'SSH_AUTH', 'AUTH', 12, 'pam_auth_failure', NULL,
     $p$^pam_(?:unix|sss)\(sshd:auth\): authentication failure;$p$,
     $p$^pam_(?:unix|sss)\(sshd:auth\): authentication failure;[^\n]{0,300}? rhost=(?P<src_ip>\S{0,255})(?:\s{1,8}user=(?P<user>\S{1,8192}))?$p$,
     '{"user": "user_account", "src_ip": "source_ip"}',
     $p$sshd(?:-session)?$p$),
    ('sshd 로그인 성공 (Accepted)', 'SSH_AUTH', 'AUTH', 20, 'ssh_login_success', NULL,
     $p$^Accepted (?:password|publickey|keyboard-interactive/pam|gssapi-with-mic|hostbased) for $p$,
     $p$^Accepted (?P<auth_method>\S{1,40}) for (?P<user>\S{1,8192})(?: from (?P<src_ip>[0-9A-Fa-f.:]{1,45}) port (?P<src_port>\d{1,10})|$)$p$,
     '{"user": "user_account", "src_ip": "source_ip"}',
     $p$sshd(?:-session)?$p$),
    ('sudo 명령 실행', 'SYSTEM_EVENT', 'AUTH', 30, 'sudo_exec', NULL,
     $p$^ {0,16}\S{1,8192}(?: : (?:TTY=[^;]{0,64} ; )?(?:PWD=[^;]{0,1024} ; )?USER=[^ ;]{1,256} ; (?:GROUP=[^;]{0,256} ; )?(?:ENV=[^;]{0,1024} ; )?COMMAND=|$)$p$,
     $p$^ {0,16}(?P<user>\S{1,8192})(?: : (?:TTY=[^;]{0,64} ; )?(?:PWD=[^;]{0,1024} ; )?USER=(?P<USER>[^ ;]{1,256}) ; (?:GROUP=[^;]{0,256} ; )?(?:ENV=[^;]{0,1024} ; )?COMMAND=(?P<COMMAND>[^\n]{1,2048})|$)$p$,
     '{"user": "user_account"}',
     $p$sudo$p$),
    ('useradd 사용자 생성', 'ACCOUNT_CHANGE', 'SYSTEM', 40, 'user_created', NULL,
     $p$^new user: name=$p$,
     $p$^new user: name=(?P<user>[^,\s]{1,8192})(?:, UID=(?P<uid>\d{1,10}))?$p$,
     '{"user": "user_account"}',
     $p$useradd$p$),
    ('userdel 사용자 삭제', 'ACCOUNT_CHANGE', 'SYSTEM', 41, 'user_deleted', NULL,
     $p$^delete user '$p$,
     $p$^delete user '(?P<user>[^']{1,8192})(?:'|$)$p$,
     '{"user": "user_account"}',
     $p$userdel$p$),
    ('usermod 그룹 변경', 'ACCOUNT_CHANGE', 'SYSTEM', 42, 'group_changed', NULL,
     $p$^(?:add|delete) '[^']{1,8192}(?:' (?:to|from) (?:shadow )?group '|$)$p$,
     $p$^(?P<action>add|delete) '(?P<user>[^']{1,8192})(?:' (?:to|from) (?:shadow )?group '(?P<group>[^']{1,256})'|$)$p$,
     '{"user": "user_account"}',
     $p$usermod$p$),
    ('usermod 사용자 변경', 'ACCOUNT_CHANGE', 'SYSTEM', 43, 'usermod', NULL,
     $p$^(?:change|lock|unlock) user '$p$,
     $p$^(?P<action>change|lock|unlock) user '(?P<user>[^']{1,8192})(?:'(?: (?P<detail>[^\n]{1,500}))?|$)$p$,
     '{"user": "user_account"}',
     $p$usermod$p$),
    ('groupadd · groupdel · groupmod 그룹 변경', 'ACCOUNT_CHANGE', 'SYSTEM', 44, 'group_changed', NULL,
     $p$^[^\n]{0,200}?(?:name=|group ')$p$,
     $p$^[^\n]{0,200}?(?:name=|group ')(?P<group>[^,'\s]{1,8192})$p$,
     '{}',
     $p$groupadd|groupdel|groupmod$p$),
    ('gpasswd 그룹 구성원 변경', 'ACCOUNT_CHANGE', 'SYSTEM', 45, 'group_changed', NULL,
     $p$^user \S{1,8192}(?: (?:added|removed) by |$)$p$,
     $p$^user (?P<user>\S{1,8192})(?: (?P<action>added|removed) by (?P<by>\S{1,256}) (?:to|from) group (?P<group>\S{1,256})|$)$p$,
     '{"user": "user_account"}',
     $p$gpasswd$p$),
    ('passwd 비밀번호 변경', 'ACCOUNT_CHANGE', 'SYSTEM', 46, 'password_changed', NULL,
     $p$^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for $p$,
     $p$^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for (?P<user>\S{1,8192})$p$,
     '{"user": "user_account"}',
     $p$passwd|chpasswd$p$),
    ('auditd 서비스 중지', 'SYSTEM_EVENT', 'SYSTEM', 50, 'auditd_stopped', NULL,
     $p$^(?:The audit daemon is exiting|Stopped (?:auditd\.service|Security Auditing Service))$p$,
     $p$^(?P<detail>The audit daemon is exiting|Stopped [^\n]{1,100})$p$,
     '{}',
     $p$auditd|audit|systemd$p$),
    ('auditd 서비스 중지 (auditd 원문)', 'SYSTEM_EVENT', 'SYSTEM', 53, 'auditd_stopped', 'EPOCH',
     $p$^type=DAEMON_END msg=audit\(\d{1,12}\.\d{1,6}:\d{1,12}\): $p$,
     $p$^type=(?P<detail>DAEMON_END) msg=audit\((?P<time>\d{1,12}\.\d{1,6}):$p$,
     '{}',
     NULL),
    ('audit 규칙 변경 (auditd 원문)', 'SYSTEM_EVENT', 'SYSTEM', 51, 'audit_rule_changed', 'EPOCH',
     $p$^type=CONFIG_CHANGE msg=audit\(\d{1,12}\.\d{1,6}:\d{1,12}\): [^\n]{0,400}?\bop="?(?:add_rule|remove_rule)\b$p$,
     $p$^type=CONFIG_CHANGE msg=audit\((?P<time>\d{1,12}\.\d{1,6}):\d{1,12}\): [^\n]{0,400}?\bop="?(?P<op>add_rule|remove_rule)\b"?(?:[^\n]{0,400}?\bkey="?(?P<key>[^"\s]{1,100}))?$p$,
     '{}',
     NULL),
    ('audit 규칙 변경 (Syslog 전달)', 'SYSTEM_EVENT', 'SYSTEM', 52, 'audit_rule_changed', NULL,
     $p$^(?:\[ {0,8}\d{1,10}\.\d{1,6}\] )?[^\n]{0,400}?\bop="?(?:add_rule|remove_rule)\b$p$,
     $p$^(?:\[ {0,8}\d{1,10}\.\d{1,6}\] )?[^\n]{0,400}?\bop="?(?P<op>add_rule|remove_rule)\b"?(?:[^\n]{0,400}?\bkey="?(?P<key>[^"\s]{1,100}))?$p$,
     '{}',
     $p$auditd|audit|auditctl|kernel$p$),
    ('방화벽 차단 (UFW · firewalld · iptables)', 'NETWORK_FW', 'NETWORK', 60, 'fw_blocked', NULL,
     $p$^(?:\[ {0,8}\d{1,10}\.\d{1,6}\] )?(?:\[UFW (?:BLOCK|REJECT)\]|[\w-]{0,40}(?:REJECT|DROP)[\w-]{0,40}:?) IN=\S{0,32} OUT=$p$,
     $p$^(?:\[ {0,8}\d{1,10}\.\d{1,6}\] )?\[?(?P<fw_rule>UFW BLOCK|UFW REJECT|[\w-]{0,40}(?:REJECT|DROP)[\w-]{0,40})\]?:? IN=(?P<in_if>\S{0,32}) OUT=(?P<out_if>\S{0,32}) [^\n]{0,300}?\bSRC=(?P<src_ip>[0-9A-Fa-f.:]{1,45}) DST=(?P<dst_ip>[0-9A-Fa-f.:]{1,45}) [^\n]{0,300}?\bPROTO=(?P<proto>\w{1,16})(?: SPT=(?P<src_port>\d{1,10}) DPT=(?P<dst_port>\d{1,10}))?$p$,
     '{"src_ip": "source_ip", "dst_ip": "dest_ip", "dst_port": "dest_port"}',
     $p$kernel$p$),
    ('웹 접근 403 (Nginx · Apache)', 'WEB_ACCESS', 'WEB', 70, 'http_403', '%d/%b/%Y:%H:%M:%S %z',
     $p$^[0-9A-Fa-f.:]{1,45} \S{1,64} \S{1,8192} \[[^\]]{1,40}\] "[A-Z]{1,16} [^"]{1,4200}" 403 $p$,
     $p$^(?P<src_ip>[0-9A-Fa-f.:]{1,45}) \S{1,64} (?P<user>\S{1,8192}) \[(?P<time>[^\]]{1,40})\] "(?P<method>[A-Z]{1,16}) (?P<path>[^ "]{1,4096})(?: (?P<protocol>HTTP/[0-9.]{1,5}))?" (?P<status>403) (?P<bytes>\d{1,20}|-)(?: "(?P<referer>[^"]{0,2048})" "(?P<user_agent>[^"]{0,2048})")?$p$,
     '{"src_ip": "source_ip", "user": "user_account"}',
     $p$nginx|apache2?|httpd$p$),
    ('웹 접근 403 (업로드 원문)', 'WEB_ACCESS', 'WEB', 72, 'http_403', '%d/%b/%Y:%H:%M:%S %z',
     $p$^[0-9A-Fa-f.:]{1,45} \S{1,64} \S{1,8192} \[[^\]]{1,40}\] "[A-Z]{1,16} [^"]{1,4200}" 403 $p$,
     $p$^(?P<src_ip>[0-9A-Fa-f.:]{1,45}) \S{1,64} (?P<user>\S{1,8192}) \[(?P<time>[^\]]{1,40})\] "(?P<method>[A-Z]{1,16}) (?P<path>[^ "]{1,4096})(?: (?P<protocol>HTTP/[0-9.]{1,5}))?" (?P<status>403) (?P<bytes>\d{1,20}|-)(?: "(?P<referer>[^"]{0,2048})" "(?P<user_agent>[^"]{0,2048})")?$p$,
     '{"src_ip": "source_ip", "user": "user_account"}',
     NULL),
    ('웹 접근 (Nginx · Apache)', 'WEB_ACCESS', 'WEB', 71, 'http_access', '%d/%b/%Y:%H:%M:%S %z',
     $p$^[0-9A-Fa-f.:]{1,45} \S{1,64} \S{1,8192} \[[^\]]{1,40}\] "[A-Z]{1,16} [^"]{1,4200}" \d{3} $p$,
     $p$^(?P<src_ip>[0-9A-Fa-f.:]{1,45}) \S{1,64} (?P<user>\S{1,8192}) \[(?P<time>[^\]]{1,40})\] "(?P<method>[A-Z]{1,16}) (?P<path>[^ "]{1,4096})(?: (?P<protocol>HTTP/[0-9.]{1,5}))?" (?P<status>\d{3}) (?P<bytes>\d{1,20}|-)(?: "(?P<referer>[^"]{0,2048})" "(?P<user_agent>[^"]{0,2048})")?$p$,
     '{"src_ip": "source_ip", "user": "user_account"}',
     $p$nginx|apache2?|httpd$p$),
    ('웹 접근 (업로드 원문)', 'WEB_ACCESS', 'WEB', 73, 'http_access', '%d/%b/%Y:%H:%M:%S %z',
     $p$^[0-9A-Fa-f.:]{1,45} \S{1,64} \S{1,8192} \[[^\]]{1,40}\] "[A-Z]{1,16} [^"]{1,4200}" \d{3} $p$,
     $p$^(?P<src_ip>[0-9A-Fa-f.:]{1,45}) \S{1,64} (?P<user>\S{1,8192}) \[(?P<time>[^\]]{1,40})\] "(?P<method>[A-Z]{1,16}) (?P<path>[^ "]{1,4096})(?: (?P<protocol>HTTP/[0-9.]{1,5}))?" (?P<status>\d{3}) (?P<bytes>\d{1,20}|-)(?: "(?P<referer>[^"]{0,2048})" "(?P<user_agent>[^"]{0,2048})")?$p$,
     '{"src_ip": "source_ip", "user": "user_account"}',
     NULL),
    ('SIEM 자체 기록 (siren)', 'SIEM_AUDIT', 'AUTH', 80, NULL, NULL,
     $p$^event=[a-z_]{1,40}(?: |$)$p$,
     $p$^(?P<kv>event=[a-z_]{1,40}(?: [^\n]{0,4096})?)$p$,
     '{"_kv": "kv", "_event_type": "siren_{event}", "user": "user_account", "src_ip": "source_ip"}',
     $p$siren$p$),
    ('Syslog 기본 (헤더만)', 'SYSTEM_EVENT', 'SYSTEM', 32000, 'syslog_generic', NULL,
     $p$^$p$,
     $p$^$p$,
     '{}',
     $p$.{0,128}$p$)
ON CONFLICT (name) DO UPDATE
   SET category = EXCLUDED.category, log_type_code = EXCLUDED.log_type_code, priority = EXCLUDED.priority,
       event_type_code = EXCLUDED.event_type_code, time_format = EXCLUDED.time_format,
       match_pattern = EXCLUDED.match_pattern, extract_pattern = EXCLUDED.extract_pattern,
       field_mapping = EXCLUDED.field_mapping, program_pattern = EXCLUDED.program_pattern, updated_at = now()
 WHERE NOT parse_rule.is_custom;   -- 웹에서 고친 규칙은 유지

-- ───────────── 탐지 규칙: SIEM 로그인 반복 실패 (05 형식, 같은 이름이 있으면 넣지 않음) ─────────────
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, time_window_sec, threshold_count, severity, suppress_sec, mitre_technique, is_active)
SELECT 'SIEM 로그인 반복 실패', 'SIEM 관리자 계정 무차별 대입', 'THRESHOLD', 'AUTH', 'siren_login_failed',
       '{"all":[]}', 'SOURCE_IP', 300, 10, 'HIGH', 600, 'T1110', TRUE
 WHERE NOT EXISTS (SELECT 1 FROM detection_rule WHERE name = 'SIEM 로그인 반복 실패' AND deleted_at IS NULL);

-- ───────────── 설정값 (06 방식: 이미 있는 키는 값을 건드리지 않음) ─────────────
INSERT INTO system_setting (setting_key, setting_value, description) VALUES
    ('parse.default_timezone',    '"Asia/Seoul"', '시간대 없는 로그 시각(RFC3164 등)을 해석할 시간대 (IANA 이름)'),
    ('parse.clock_skew_warn_sec', '300',          '발생 시각과 수집 시각 차이가 이 초를 넘으면 extra.time_skew_sec 기록'),
    ('parse.rule_refresh_sec',    '30',           '파서가 파싱 규칙을 다시 읽는 주기(초)'),
    ('parse.heartbeat_sec',       '10',           '파서 상태(service_status PARSER) 갱신 주기(초)'),
    ('parse.heartbeat_stale_sec', '30',           '이 시간(초) 동안 파서 상태 갱신이 없으면 화면에서 중지로 표시'),
    ('parse.retry_max_rows',      '10000',        '파싱 오류 일괄 재시도 1회 최대 건수'),
    ('ui.raw_search_max_days',    '7',            '원본 로그 검색 최대 기간(일)'),
    ('parse.repeat_expand_max',   '10',          'rsyslog "message repeated N times" 줄을 펼칠 최대 이벤트 수 (넘으면 extra.repeat_truncated)'),
    ('parse.self_target_name',    '"SIEM 자체 기록"',
     'SIEM 자체 이벤트(siren_*)를 담는 내부 수집 대상 이름. 파서가 없으면 만든다 (FILE_UPLOAD · 127.0.0.1)'),
    ('parse.self_watch_lag_sec',  '5',
     'SIEM 자체 이벤트 DB 감시: created_at 이 이 초 지난 행만 읽는다 (커밋 순서가 ID 순서와 달라 생기는 누락 방지)'),
    ('parse.regex_timeout_ms',    '100',
     '파싱 규칙 정규식 1회 실행 시간 상한(ms). match 가 넘으면 그 규칙 불일치, 필드 추출이 넘으면 REGEX_TIMEOUT 실패')
ON CONFLICT (setting_key) DO NOTHING;

-- 반복 펼치기 상한 기본값 100 → 10 (sshd MaxAuthTries 수준). 관리자가 바꾼 값은 유지: 100 일 때만
UPDATE system_setting SET setting_value = '10' WHERE setting_key = 'parse.repeat_expand_max' AND setting_value = '100';

-- ───────────── SIEM 자체 이벤트: syslog → DB 감시 (Q16 a) ─────────────
-- syslog 로 들어온 'siren' 줄은 누구나 만들 수 있으므로 siren_* 이벤트로 쓰지 않는다 (파서도 SIEM_AUDIT 규칙을 무시).
-- 대신 파서(parser.selfwatch)가 login_history · admin_audit_log 의 새 행을 커서 이후부터 읽어 siren_* 이벤트를 만든다.
UPDATE parse_rule SET is_active = FALSE, updated_at = now() WHERE category = 'SIEM_AUDIT' AND is_active;
DELETE FROM system_setting WHERE setting_key = 'parse.self_sender_cidrs';   -- 이전 방식(송신지 대역) 설정 정리

-- 감시 커서 (출처 테이블별 마지막으로 처리한 ID). 행이 없으면 파서가 현재 최대 ID 로 만든다 (소급하지 않음)
CREATE TABLE IF NOT EXISTS parse_cursor (
    name       VARCHAR(50) PRIMARY KEY,                     -- login_history / admin_audit_log
    last_id    BIGINT      NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 잠금 첫 시도 판단(같은 아이디의 직전 행)용
CREATE INDEX IF NOT EXISTS ix_login_history_login ON login_history (input_login_id, history_id DESC);

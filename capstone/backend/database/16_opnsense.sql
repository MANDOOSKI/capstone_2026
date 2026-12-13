-- OPNsense · pfSense 방화벽 차단 로그(filterlog) 연동 · 파싱 규칙 · 탐지 규칙
-- 여러 번 실행해도 안전 (ON CONFLICT · WHERE NOT EXISTS). 08 다음, 99 앞에서 실행한다.
-- 받는 형식: 방화벽 원격 로깅(System › Settings › Logging › Remote, 애플리케이션 filter) → 수집기 514/TCP.
--   filterlog[4321]: 96,,,fae559338f65e11c53669fc3642c93c2,vtnet0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.0.0.66,172.16.10.10,51234,22,0,S,1234567890,,64240,,mss
--   filterlog[4321]: 97,,,fae559338f65e11c53669fc3642c93c2,vtnet0,match,block,in,6,0x00,0x00000,64,tcp,6,40,2001:db8::66,2001:db8:1::10,51234,443,0,S,1,,64800,,
-- 차단(block) · 거부(reject) 줄만 fw_blocked(08 의 이벤트 유형)로 받는다. 통과(pass) 줄은 일반 syslog 로 남는다.
-- 포트 자리: TCP · UDP 는 출발지 · 목적지 포트, ICMP 등은 단어(request · unreach)라 포트 없이 받는다.

-- ───────────── 파싱 규칙 (08 방식: 같은 이름이면 내용 갱신, is_active 는 유지. 웹에서 고친 규칙(is_custom)은 건너뜀) ─────────────
-- IP · 목적지 포트는 표준 컬럼, 규칙 번호 · 라벨(규칙 UUID) · 인터페이스 · 사유 · 동작 · 방향 · 프로토콜 · 출발지 포트는 extra.
INSERT INTO parse_rule (name, category, log_type_code, priority, event_type_code, time_format,
                        match_pattern, extract_pattern, field_mapping, program_pattern) VALUES
    ('OPNsense 방화벽 차단 (IPv4)', 'NETWORK_FW', 'NETWORK', 91, 'fw_blocked', NULL,
     $p$^\d{1,10},\d{0,10},[^,\n]{0,64},[^,\n]{0,64},[^,\n]{1,32},[^,\n]{1,32},(?:block|reject),(?:in|out),4,$p$,
     $p$^(?P<rule_no>\d{1,10}),(?P<sub_rule>\d{0,10}),[^,\n]{0,64},(?P<rule_label>[^,\n]{0,64}),(?P<in_if>[^,\n]{1,32}),(?P<reason>[^,\n]{1,32}),(?P<fw_action>block|reject),(?P<direction>in|out),4,[^,\n]{0,10},[^,\n]{0,10},\d{0,5},\d{0,10},\d{0,10},[^,\n]{0,16},\d{1,3},(?P<proto>[A-Za-z0-9-]{1,20}),\d{0,10},(?P<src_ip>[0-9.]{7,15}),(?P<dst_ip>[0-9.]{7,15})(?:,(?P<src_port>\d{1,5}),(?P<dst_port>\d{1,5}))?(?:,[^\n]{0,1000})?$$p$,
     '{"src_ip": "source_ip", "dst_ip": "dest_ip", "dst_port": "dest_port"}',
     $p$filterlog$p$),
    ('OPNsense 방화벽 차단 (IPv6)', 'NETWORK_FW', 'NETWORK', 92, 'fw_blocked', NULL,
     $p$^\d{1,10},\d{0,10},[^,\n]{0,64},[^,\n]{0,64},[^,\n]{1,32},[^,\n]{1,32},(?:block|reject),(?:in|out),6,$p$,
     $p$^(?P<rule_no>\d{1,10}),(?P<sub_rule>\d{0,10}),[^,\n]{0,64},(?P<rule_label>[^,\n]{0,64}),(?P<in_if>[^,\n]{1,32}),(?P<reason>[^,\n]{1,32}),(?P<fw_action>block|reject),(?P<direction>in|out),6,[^,\n]{0,10},[^,\n]{0,10},\d{0,5},(?P<proto>[A-Za-z0-9-]{1,20}),\d{1,3},\d{0,10},(?P<src_ip>[0-9A-Fa-f:.]{2,45}),(?P<dst_ip>[0-9A-Fa-f:.]{2,45})(?:,(?P<src_port>\d{1,5}),(?P<dst_port>\d{1,5}))?(?:,[^\n]{0,1000})?$$p$,
     '{"src_ip": "source_ip", "dst_ip": "dest_ip", "dst_port": "dest_port"}',
     $p$filterlog$p$)
ON CONFLICT (name) DO UPDATE
   SET category = EXCLUDED.category, log_type_code = EXCLUDED.log_type_code, priority = EXCLUDED.priority,
       event_type_code = EXCLUDED.event_type_code, time_format = EXCLUDED.time_format,
       match_pattern = EXCLUDED.match_pattern, extract_pattern = EXCLUDED.extract_pattern,
       field_mapping = EXCLUDED.field_mapping, program_pattern = EXCLUDED.program_pattern, updated_at = now()
 WHERE NOT parse_rule.is_custom;   -- 웹에서 고친 규칙은 유지

-- ───────────── 탐지 규칙 (05 형식: 같은 이름이 있으면 넣지 않음 = 화면에서 바꾼 값 유지) ─────────────
-- fw_blocked 는 UFW · iptables(08) 와 OPNsense(16) 가 함께 쓴다. 두 규칙 모두 어느 방화벽에서 와도 적용된다.
-- 같은 출발지가 짧은 시간에 많이 차단되면 스캔 · 무차별 시도로 본다.
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, time_window_sec, threshold_count, severity, suppress_sec, mitre_technique, is_active)
SELECT '방화벽 차단 반복', '같은 출발지가 1분에 30회 넘게 차단됨 (스캔 · 무차별 시도)', 'THRESHOLD', 'NETWORK', 'fw_blocked',
       '{"all":[]}', 'SOURCE_IP', 60, 30, 'MEDIUM', 600, 'T1046', TRUE
 WHERE NOT EXISTS (SELECT 1 FROM detection_rule WHERE name = '방화벽 차단 반복' AND deleted_at IS NULL);

-- 원격 관리 · DB 포트로 들어오다 막힌 접속. 경계 방화벽이면 흔하므로 등급은 MEDIUM, 출발지별 10분에 한 번만.
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, time_window_sec, threshold_count, severity, suppress_sec, mitre_technique, is_active)
SELECT '관리 포트 접근 차단', 'SSH · Telnet · RDP · SMB · DB 포트로의 접속이 방화벽에서 차단됨', 'CONDITION', 'NETWORK', 'fw_blocked',
       '{"all":[{"field":"dest_port","op":"in","value":["22","23","445","1433","3306","3389","5432"]}]}', 'SOURCE_IP', NULL, NULL,
       'MEDIUM', 600, 'T1021', TRUE
 WHERE NOT EXISTS (SELECT 1 FROM detection_rule WHERE name = '관리 포트 접근 차단' AND deleted_at IS NULL);

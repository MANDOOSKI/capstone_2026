-- Suricata IDS 경보 연동 · 이벤트 유형 · 파싱 규칙 · 탐지 규칙
-- 여러 번 실행해도 안전 (ON CONFLICT · WHERE NOT EXISTS). 04 · 05 · 08 다음, 99 앞에서 실행한다.
-- 받는 형식: Suricata outputs.syslog(경보 한 줄) → rsyslog → 수집기. eve.json(JSON)은 파서가 풀지 않으므로 쓰지 않는다.
--   suricata[13478]: [1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.99.1:56037 -> 192.168.99.20:22

-- ───────────── 이벤트 유형 (08 방식: 이미 있으면 이름 · 공격 유형 · 기본 등급 갱신) ─────────────
INSERT INTO event_type (event_type_code, name, log_type_code, attack_type, mitre_technique, default_severity) VALUES
    ('ids_alert', 'IDS 경보 (Suricata)', 'NETWORK', 'IDS 탐지', NULL, 'LOW')
ON CONFLICT (event_type_code) DO UPDATE
   SET name = EXCLUDED.name, attack_type = EXCLUDED.attack_type,
       mitre_technique = EXCLUDED.mitre_technique, default_severity = EXCLUDED.default_severity;

-- ───────────── 파싱 규칙 (08 방식: 같은 이름이면 내용 갱신, is_active 는 유지. 웹에서 고친 규칙(is_custom)은 건너뜀) ─────────────
-- IP · 포트는 표준 컬럼, gid · sid · rev · signature · classification · ids_priority · proto 는 extra.
-- ICMP 는 포트 자리에 type · code 가 온다. 포트가 없는 경보도 받는다.
INSERT INTO parse_rule (name, category, log_type_code, priority, event_type_code, time_format,
                        match_pattern, extract_pattern, field_mapping, program_pattern) VALUES
    ('Suricata 경보', 'IDS_ALERT', 'NETWORK', 90, 'ids_alert', NULL,
     $p$^\[\d{1,10}:\d{1,10}:\d{1,10}\] $p$,
     $p$^\[(?P<gid>\d{1,10}):(?P<sid>\d{1,10}):(?P<rev>\d{1,10})\] (?P<signature>[^\[\n]{1,500}?)(?: \[Classification: (?P<classification>[^\]\n]{0,200})\])? \[Priority: (?P<ids_priority>\d{1,3})\] \{(?P<proto>[A-Za-z0-9-]{1,20})\} (?P<src_ip>[0-9A-Fa-f.:]{1,45}?)(?::(?P<src_port>\d{1,5}))? -> (?P<dst_ip>[0-9A-Fa-f.:]{1,45}?)(?::(?P<dst_port>\d{1,5}))?$$p$,
     '{"src_ip": "source_ip", "dst_ip": "dest_ip", "dst_port": "dest_port"}',
     $p$suricata$p$)
ON CONFLICT (name) DO UPDATE
   SET category = EXCLUDED.category, log_type_code = EXCLUDED.log_type_code, priority = EXCLUDED.priority,
       event_type_code = EXCLUDED.event_type_code, time_format = EXCLUDED.time_format,
       match_pattern = EXCLUDED.match_pattern, extract_pattern = EXCLUDED.extract_pattern,
       field_mapping = EXCLUDED.field_mapping, program_pattern = EXCLUDED.program_pattern, updated_at = now()
 WHERE NOT parse_rule.is_custom;   -- 웹에서 고친 규칙은 유지

-- ───────────── 탐지 규칙 (05 형식: 같은 이름이 있으면 넣지 않음 = 화면에서 바꾼 값 유지) ─────────────
-- Suricata Priority 1 · 2(높음 · 중간) 경보는 한 건마다 위협 이벤트로 올린다.
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, time_window_sec, threshold_count, severity, suppress_sec, mitre_technique, is_active)
SELECT 'IDS 고위험 경보', 'Suricata Priority 1·2 경보', 'CONDITION', 'NETWORK', 'ids_alert',
       '{"all":[{"field":"extra.ids_priority","op":"in","value":["1","2"]}]}', 'SOURCE_IP', NULL, NULL,
       'HIGH', 300, NULL, TRUE
 WHERE NOT EXISTS (SELECT 1 FROM detection_rule WHERE name = 'IDS 고위험 경보' AND deleted_at IS NULL);

-- 같은 출발지에서 경보가 몰리면(스캔 · 무차별 대입 · 연속 공격) 등급을 올린다.
INSERT INTO detection_rule (name, description, detect_method, log_type_code, event_type_code, condition_expr,
                            group_by, time_window_sec, threshold_count, severity, suppress_sec, mitre_technique, is_active)
SELECT 'IDS 경보 반복', '같은 출발지의 Suricata 경보 반복 (스캔 · 연속 공격)', 'THRESHOLD', 'NETWORK', 'ids_alert',
       '{"all":[]}', 'SOURCE_IP', 300, 10, 'CRITICAL', 600, NULL, TRUE
 WHERE NOT EXISTS (SELECT 1 FROM detection_rule WHERE name = 'IDS 경보 반복' AND deleted_at IS NULL);

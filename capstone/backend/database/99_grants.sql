GRANT CONNECT ON DATABASE siren_db TO siren_app;
GRANT USAGE ON SCHEMA public TO siren_app;

-- 일반 테이블: 조회/추가/수정/삭제
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO siren_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO siren_app;

-- TB_04 admin_audit_log: INSERT 전용 (UPDATE/DELETE 권한 회수)
REVOKE UPDATE, DELETE ON admin_audit_log FROM siren_app;
-- 앱 접속 롤 권한. 새 테이블을 만든 뒤 다시 실행한다(여러 번 실행해도 안전).
-- 앱 롤 이름은 psql 변수로 받는다:  psql -v app_role=<DB_USER> ...  (init_db.sh 가 .env 의 DB_USER 로 넘긴다)
-- DB 이름은 현재 접속한 DB를 쓴다 (운영 DB, 테스트 DB 공용).
\if :{?app_role}
\else
    \echo 'app_role 변수가 필요합니다 (psql -v app_role=<앱 롤>)'
    DO $$ BEGIN RAISE EXCEPTION 'app_role 변수가 필요합니다'; END $$;
    \quit
\endif

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'app_role') \gexec
GRANT USAGE ON SCHEMA public TO :"app_role";

-- 일반 테이블: 조회/추가/수정/삭제
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_role";
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO :"app_role";

-- TB_04 admin_audit_log: INSERT 전용 (UPDATE/DELETE 권한 회수)
REVOKE UPDATE, DELETE ON admin_audit_log FROM :"app_role";

-- 로그인 이력: INSERT·SELECT 전용
REVOKE UPDATE, DELETE ON login_history FROM :"app_role";

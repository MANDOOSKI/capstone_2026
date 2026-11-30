-- 운영 보조 (설치 · 배포, WBS 5.x). 여러 번 실행해도 안전. 08(ensure_partitions) 다음, 99 전에 실행한다.

-- 다음 달 파티션 미리 만들기 (siren-partitions.timer 가 매일 부른다).
-- ensure_partitions(int) 는 소유자 전용이라, 앱 롤(siren_app)이 소유자 비밀번호 없이 부를 수 있게
-- 개월 수를 고정한 SECURITY DEFINER 래퍼만 연다 (인자 없음 → 앱 롤이 임의 범위를 만들 수 없다).
CREATE OR REPLACE FUNCTION ensure_partitions_ahead()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM public.ensure_partitions(2);
END $$;

REVOKE EXECUTE ON FUNCTION ensure_partitions_ahead() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_partitions_ahead() TO :"app_role";

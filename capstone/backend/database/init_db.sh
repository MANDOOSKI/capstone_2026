#!/usr/bin/env bash
# DB 테이블 적용 스크립트. sudo(postgres 슈퍼유저)로 접속해 소유자 롤(siren_db)로 전환한 뒤 실행한다.
# DB 롤 비밀번호는 필요 없고 sudo 비밀번호만 묻는다.
#
#   ./init_db.sh siren_db 04 05 06 99   # 지정한 DB 에 지정한 파일만 적용
#   ./init_db.sh --test                 # 테스트 DB(DB_TEST_NAME)를 지우고 새로 만든 뒤 전체 적용
#   ./init_db.sh siren_db --rerun       # 다시 실행해도 안전한 파일만 (업그레이드)
#   SIREN_PSQL='psql -h db.example -U postgres' PGPASSWORD=… ./init_db.sh siren 01 …   # 원격 DB
#
# 롤 · DB 이름: 환경변수 > ../.env > 기본값
#   DB_USER(앱 롤, 필수) · DB_OWNER(소유자 롤, 기본 siren_db) · DB_TEST_NAME(기본 siren_test)
set -euo pipefail

cd "$(dirname "$0")"

# .env 는 source 하지 않고 필요한 키만 꺼낸다 (공백 · 한국어 값이 있을 수 있음)
env_get() {
    [[ -f ../.env ]] || return 0
    grep -E "^$1=" ../.env | tail -1 | cut -d= -f2- | sed -e 's/\r$//' -e "s/^[\"']//" -e "s/[\"']\$//" || true
}
APP_ROLE=${DB_USER:-$(env_get DB_USER)}
OWNER=${DB_OWNER:-$(env_get DB_OWNER)}
OWNER=${OWNER:-siren_db}
TEST_DB=${DB_TEST_NAME:-$(env_get DB_TEST_NAME)}
TEST_DB=${TEST_DB:-siren_test}

[[ -n "$APP_ROLE" ]] || { echo "앱 롤이 필요합니다: 환경변수 DB_USER 또는 ../.env 의 DB_USER"; exit 1; }
for v in "$APP_ROLE" "$OWNER" "$TEST_DB"; do   # SQL 에 그대로 들어가므로 식별자 형식만 허용
    [[ "$v" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "롤/DB 이름 형식 오류: $v"; exit 1; }
done
ALL=(01 02 04 05 06 07 08 09 10 11 12 13 14 15 16 99)
# 이미 만든 DB 에 다시 실행해도 안전한 파일 (01 · 02 · 04 · 05 는 CREATE TABLE 이라 처음 한 번만). 설치기 업그레이드가 쓴다
RERUN=(06 07 08 09 10 11 12 13 14 15 16 99)
# 슈퍼유저(또는 DB 관리자)로 psql 을 실행하는 명령. 설치기는 원격 DB 면 'psql -h … -U …', 로컬이면 'runuser -u postgres -- psql'
read -r -a PSQL <<< "${SIREN_PSQL:-sudo -u postgres psql}"

if [[ "${1:-}" == "--test" ]]; then
    DB=$TEST_DB
    FILES=("${ALL[@]}")
    echo "[1/2] $DB 재생성"
    # postgres 계정이 현재(홈) 디렉터리에 들어갈 수 없어 생기는 경고를 피하려고 /tmp 에서 실행
    (cd /tmp && sudo -u postgres dropdb --if-exists "$DB")
    (cd /tmp && sudo -u postgres createdb -O "$OWNER" "$DB")
else
    DB=${1:?사용법: ./init_db.sh <DB이름> <번호...> | ./init_db.sh --test}
    shift
    FILES=("$@")
    [[ "${FILES[0]:-}" == "--rerun" ]] && FILES=("${RERUN[@]}")
    [[ ${#FILES[@]} -gt 0 ]] || { echo "적용할 파일 번호를 지정하세요 (예: 04 05 06 99)"; exit 1; }
fi

PATHS=()
for n in "${FILES[@]}"; do
    f=$(ls ${n}_*.sql 2>/dev/null | head -1) || true
    [[ -n "$f" ]] || { echo "파일 없음: ${n}_*.sql"; exit 1; }
    PATHS+=("$f")
    echo "  적용 예정: $f"
done

echo "[2/2] $DB 에 적용 (하나라도 실패하면 전체 롤백)"
# 홈 디렉터리는 postgres 계정이 읽을 수 없어서 SQL 을 표준 입력으로 넘긴다.
# cat 은 원래 디렉터리에서, psql 만 /tmp 에서 실행한다.
# SET ROLE 로 소유자를 siren_db 로 맞춘다 (01·02 를 만든 롤과 같게).
{ echo "SET ROLE $OWNER;"; cat "${PATHS[@]}"; } \
    | (cd /tmp && "${PSQL[@]}" -d "$DB" -v ON_ERROR_STOP=1 -v app_role="$APP_ROLE" --single-transaction -q)
echo "완료: $DB"

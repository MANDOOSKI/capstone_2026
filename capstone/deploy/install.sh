#!/usr/bin/env bash
# SIREN SIEM 설치 · 업그레이드 (Ubuntu 22.04 · Rocky Linux 9, 오프라인 번들)
#
#   sudo ./install.sh                       # 대화형
#   sudo ./install.sh --config answers.env  # 답변 파일 (비밀번호는 묻거나 환경변수)
#   sudo ./install.sh --upgrade             # 이미 설치된 서버 업그레이드 (백업 → 교체 → SQL 재적용)
#
# 번들 구조 (압축을 푼 디렉터리에서 실행):
#   app/  wheels/(+requirements.lock)  pkgs/<os>/(+FONT_PATH)  deploy/  install.sh  SHA256SUMS
#
# 비밀번호: 앱 DB 롤 비밀번호는 자동으로 만든다. 원격 DB 관리자 · 첫 웹 관리자 비밀번호는 묻거나(read -s)
# 환경변수 SIREN_DB_ADMIN_PASSWORD · SIREN_ADMIN_PASSWORD 로 받는다 (답변 파일에는 넣지 않는다).
set -euo pipefail
umask 077
# 상대 경로($0)를 먼저 절대 경로로 바꾼 뒤 cd / 한다
SRC=$(cd "$(dirname "$0")" && pwd)
[[ -d "$SRC/app" ]] || SRC=$(cd "$SRC/.." && pwd)   # 번들 최상위 install.sh 또는 deploy/install.sh
cd /
PREFIX=/opt/siren
ETC=/etc/siren
VAR=/var/lib/siren
BACKUP=/var/backups/siren
SVC_USER=siren
UNITS=(siren-web siren-collector siren-parser siren-detector)
APP_PORT=31345
SYSLOG_PORT=514
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

CONFIG=""
UPGRADE=0
WORK=""
SWAPPED=0

log()  { printf '\n\033[1m[siren]\033[0m %s\n' "$*"; }
STEP=0; STEPS=9
step() { STEP=$((STEP + 1)); printf '\n\033[1;36m[%d/%d]\033[0m \033[1m%s\033[0m  (%s)\n' "$STEP" "$STEPS" "$*" "$(date +%T)"; }
warn() { printf '\033[33m[경고]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[오류]\033[0m %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --config) CONFIG=$(realpath "${2:?--config 다음에 파일 경로}"); shift 2 ;;
        --upgrade) UPGRADE=1; shift ;;
        -h|--help) usage 0 ;;
        *) usage 1 ;;
    esac
done
[[ $EUID -eq 0 ]] || die "root 로 실행하세요 (sudo)."
LOG=/var/log/siren-install.log
(umask 077; : >> "$LOG")
exec > >(tee -a "$LOG") 2>&1   # 비밀번호는 출력하지 않으므로 로그에 남지 않는다
log "설치 로그: $LOG ($(date "+%F %T"))"

# 비밀번호는 셸 변수로만 (자식 프로세스 환경에 남기지 않고, 필요한 명령에만 PGPASSWORD 로 넘긴다)
DB_ADMIN_PW=${SIREN_DB_ADMIN_PASSWORD:-}
ADMIN_PW=${SIREN_ADMIN_PASSWORD:-}
ADMIN_LATER=${SIREN_ADMIN_LATER:-no}   # yes: 관리자는 설치 뒤 deploy/create-admin.sh 로 직접 만든다
unset SIREN_DB_ADMIN_PASSWORD SIREN_ADMIN_PASSWORD SIREN_DB_PASSWORD

# ───────────── 실패 시 정리 · 업그레이드 되돌리기 ─────────────

on_exit() {
    local rc=$?
    if [[ $rc -ne 0 && $SWAPPED -eq 1 ]]; then
        warn "업그레이드 실패 — 이전 프로그램으로 되돌립니다."
        if [[ -d "$PREFIX/app.prev" && -d "$PREFIX/venv.prev" ]]; then
            rm -rf "$PREFIX/app" "$PREFIX/venv"
            mv "$PREFIX/app.prev" "$PREFIX/app"; mv "$PREFIX/venv.prev" "$PREFIX/venv"
            systemctl start "${UNITS[@]/%/.service}" siren-partitions.timer 2>/dev/null || true
            warn "되돌림 완료. DB 는 업그레이드 SQL 이 적용됐을 수 있습니다 — 백업: $BACKUP"
        fi
    fi
    [[ -n "$WORK" && -d "$WORK" ]] && rm -rf "$WORK"
    exit "$rc"
}
trap on_exit EXIT

# ───────────── 번들 검증 (root 전용 복사본만 쓴다) ─────────────

step "번들 검증"
[[ -f "$SRC/SHA256SUMS" && -d "$SRC/app/backend" && -d "$SRC/wheels" ]] || die "번들 디렉터리에서 실행하세요 ($SRC)."
[[ -z "$(find "$SRC" -type l -print -quit)" ]] || die "번들에 심볼릭 링크가 있습니다 — 거부합니다."
WORK=$(mktemp -d /root/siren-install.XXXXXX)
chmod 700 "$WORK"
B=$WORK/bundle
mkdir "$B"
# tar 가 없는 최소 설치(Rocky minimal)도 있으므로 cp 로 복사 (root 가 만들므로 소유자 root, 권한은 umask 077 적용)
cp -R "$SRC/." "$B/"
(cd "$B" && sha256sum --quiet --strict -c SHA256SUMS) || die "SHA256SUMS 검증 실패 — 번들이 손상되었거나 바뀌었습니다."
listed=$(sed -E 's/^[0-9a-f]{64} [ *]//; s#^\./##' "$B/SHA256SUMS" | sort)
actual=$(cd "$B" && find . -type f ! -path ./SHA256SUMS | sed 's#^\./##' | sort)
[[ "$listed" == "$actual" ]] || die "번들 파일 목록이 SHA256SUMS 와 다릅니다 (추가 · 누락 파일): $(diff <(echo "$listed") <(echo "$actual") | head -5 | tr '\n' ' ')"

# ───────────── 답변 ─────────────

INTERACTIVE=1
if [[ -n "$CONFIG" ]]; then
    [[ -f "$CONFIG" ]] || die "답변 파일이 없습니다: $CONFIG"
    INTERACTIVE=0
    # 값만 읽는다 (소스로 실행하지 않음)
    while IFS='=' read -r k v; do
        [[ "$k" =~ ^SIREN_[A-Z0-9_]+$ ]] || continue
        [[ "$k" =~ PASSWORD ]] && die "답변 파일에는 비밀번호를 넣지 마세요: $k"
        v=${v%$'\r'}; v=${v#\"}; v=${v%\"}
        printf -v "$k" '%s' "$v"
    done < <(grep -E '^[A-Z0-9_]+=' "$CONFIG")
fi

ask() {   # ask VAR "질문" "기본값"
    local var=$1 prompt=$2 def=${3:-} cur=${!1:-}
    if [[ -n "$cur" ]]; then return; fi
    if [[ $INTERACTIVE -eq 1 ]]; then read -r -p "$prompt [${def}]: " cur; fi
    cur=${cur//$'\r'/}                                  # Windows 터미널 CR · 앞뒤 공백 제거
    cur="${cur#"${cur%%[![:space:]]*}"}"; cur="${cur%"${cur##*[![:space:]]}"}"
    printf -v "$var" '%s' "${cur:-$def}"
}

ask_secret() {   # ask_secret VAR "질문" — 이미 값이 있으면 그대로
    local var=$1 prompt=$2 a b
    [[ -n "${!1:-}" ]] && return
    [[ -t 0 ]] || die "$prompt 가 필요합니다 (환경변수로 주거나 터미널에서 실행)."
    while true; do
        read -r -s -p "$prompt: " a; echo
        read -r -s -p "$prompt (확인): " b; echo
        [[ -n "$a" && "$a" == "$b" ]] && break
        warn "비어 있거나 서로 다릅니다."
    done
    printf -v "$var" '%s' "$a"
}

ident_ok() { [[ "$1" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "이름 형식 오류(소문자 · 숫자 · _): $1"; }
host_ok()  { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ || "$1" =~ ^[0-9A-Fa-f:]{2,39}$ ]] \
                 || die "호스트 이름 · IP 형식 오류: $1"; }
port_ok()  { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( $1 >= 1 && $1 <= 65535 )) || die "포트 형식 오류: $1"; }
ip_ok()    { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$1" =~ ^[0-9A-Fa-f:]{2,39}$ ]] || die "IP 형식 오류: $1"; }

# psql_set 이름 값 — psql 변수 정의 줄 (값은 표준 입력으로만: 명령줄에 두면 ps 에 보인다)
psql_set() {
    local v=${2//\\/\\\\}
    v=${v//\'/\'\'}
    printf "\\set %s '%s'\n" "$1" "$v"
}

# ───────────── OS ─────────────

# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}:${VERSION_ID%%.*}" in
    ubuntu:22) OS=ubuntu22; PY=python3.10; FONT=/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc
               NGINX_CONF=/etc/nginx/sites-available/siren.conf; NGINX_INC=/etc/nginx/snippets/siren-headers.conf ;;
    rocky:9)   OS=rocky9;   PY=python3.11; FONT=/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc
               NGINX_CONF=/etc/nginx/conf.d/siren.conf; NGINX_INC=/etc/nginx/siren-headers.conf ;;
    *) die "지원하지 않는 OS: ${PRETTY_NAME:-unknown} (Ubuntu 22.04 · Rocky Linux 9 만)" ;;
esac
PKGDIR=$B/pkgs/$OS
log "OS: $PRETTY_NAME → $OS"

if [[ -d "$PREFIX/app" && $UPGRADE -eq 0 ]]; then die "이미 설치돼 있습니다. 업그레이드는 --upgrade 로."; fi
if [[ $UPGRADE -eq 1 && ! -f "$ETC/install.conf" ]]; then die "--upgrade: $ETC/install.conf 가 없습니다."; fi

# ───────────── 1. 답변 모으기 ─────────────

if [[ $UPGRADE -eq 1 ]]; then
    # 처음 설치 때 남긴 값 (root 0600, 비밀 없음). 형식을 다시 검사한다
    while IFS='=' read -r k v; do
        [[ "$k" =~ ^(OS|DB_MODE|DB_HOST|DB_PORT|DB_NAME|DB_APP_USER|DB_OWNER|DB_ADMIN_USER|SERVER_NAME)$ ]] && printf -v "$k" '%s' "$v"
    done < "$ETC/install.conf"
    APP_DB_PW=$(grep -E '^DB_PASSWORD=[A-Za-z0-9_.:@%+,/=~^!*&()-]+$' "$ETC/siren.env" | cut -d= -f2-) || die "siren.env 의 DB_PASSWORD 를 읽지 못했습니다 (공백 · 따옴표 · \\ · \$ · # · \` 는 쓸 수 없음)."
else
    ask DB_MODE "DB 위치 (local / remote)" "${SIREN_DB_MODE:-local}"
    ask DB_NAME "DB 이름" "${SIREN_DB_NAME:-siren}"
    ask DB_APP_USER "앱 접속 롤" "${SIREN_DB_APP_USER:-siren_app}"
    ask DB_OWNER "테이블 소유자 롤" "${SIREN_DB_OWNER:-siren_db}"
    if [[ ${DB_MODE:-} == remote ]]; then
        ask DB_HOST "DB 서버 주소" "${SIREN_DB_HOST:-}"
        ask DB_PORT "DB 포트" "${SIREN_DB_PORT:-5432}"
        ask DB_ADMIN_USER "DB 관리자 롤 (DB · 롤 생성 권한)" "${SIREN_DB_ADMIN_USER:-postgres}"
    else
        DB_HOST=127.0.0.1; DB_PORT=5432; DB_ADMIN_USER=postgres
    fi
    ask SERVER_NAME "웹 접속 이름 (인증서 CN · nginx server_name)" "${SIREN_SERVER_NAME:-$(hostname -f 2>/dev/null || hostname)}"
    ask TLS_MODE "HTTPS 인증서 (self=자체 서명 / file=가진 인증서)" "${SIREN_TLS_MODE:-self}"
    if [[ $TLS_MODE == file ]]; then
        ask TLS_CERT "인증서 파일" "${SIREN_TLS_CERT:-}"
        ask TLS_KEY "개인 키 파일" "${SIREN_TLS_KEY:-}"
        [[ -f "$TLS_CERT" && -f "$TLS_KEY" ]] || die "인증서 · 키 파일을 찾을 수 없습니다."
    else
        ask TLS_IPS "인증서에 넣을 IP (쉼표 구분)" "${SIREN_TLS_IPS:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
    fi
    ask ADMIN_LOGIN "첫 관리자 아이디" "${SIREN_ADMIN_LOGIN:-admin}"
    ask ADMIN_NAME "첫 관리자 표시 이름" "${SIREN_ADMIN_NAME:-관리자}"
    ask OPEN_FIREWALL "방화벽 열기 (yes / no)" "${SIREN_OPEN_FIREWALL:-yes}"
    ask WEB_WORKERS "웹 워커 수" "${SIREN_WEB_WORKERS:-2}"
    APP_DB_PW=$(openssl rand -hex 24)   # 앱 롤 비밀번호: 사람이 정하지 않는다 (siren.env 에만)
fi
[[ $DB_MODE == local || $DB_MODE == remote ]] || die "DB 위치는 local 또는 remote (입력값: $(printf %q "$DB_MODE"))"
for v in "$DB_NAME" "$DB_APP_USER" "$DB_OWNER" "$DB_ADMIN_USER"; do ident_ok "$v"; done
host_ok "$DB_HOST"; port_ok "$DB_PORT"; host_ok "$SERVER_NAME"
if [[ $UPGRADE -eq 0 ]]; then
    [[ "$WEB_WORKERS" =~ ^[1-9][0-9]?$ ]] || die "워커 수 형식 오류"
    [[ "$ADMIN_LOGIN" =~ ^[A-Za-z0-9._-]{3,50}$ ]] || die "관리자 아이디 형식 오류"
    IFS=',' read -r -a TLS_IP_LIST <<< "${TLS_IPS:-}"
    for ip in "${TLS_IP_LIST[@]}"; do ip=${ip// /}; [[ -z "$ip" ]] || ip_ok "$ip"; done
    [[ $ADMIN_LATER == yes ]] || ask_secret ADMIN_PW "첫 관리자 비밀번호 (정책: 시스템 설정의 최소 길이 · 조합)"
fi
[[ $DB_MODE == remote ]] && ask_secret DB_ADMIN_PW "DB 관리자($DB_ADMIN_USER) 비밀번호"

# 슈퍼유저(또는 DB 관리자) psql · pg_dump 명령 (배열 — 값은 위에서 형식 검사함)
if [[ $DB_MODE == local ]]; then
    ADMIN_PSQL=(runuser -u postgres -- psql)
    ADMIN_DUMP=(runuser -u postgres -- pg_dump)
else
    ADMIN_PSQL=(psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER")
    ADMIN_DUMP=(pg_dump -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER")
fi
admin_psql() {   # admin_psql <db> [psql 인자...]   (표준 입력 = SQL)
    local db=$1; shift
    PGPASSWORD="$DB_ADMIN_PW" "${ADMIN_PSQL[@]}" -X -q -v ON_ERROR_STOP=1 -d "$db" "$@"
}
app_psql() {     # 앱 롤로 (DML · 설치 확인)
    PGPASSWORD="$APP_DB_PW" psql -X -q -v ON_ERROR_STOP=1 -h "$DB_HOST" -p "$DB_PORT" -U "$DB_APP_USER" -d "$DB_NAME" "$@"
}

# ───────────── 2. 패키지 (번들 저장소만) ─────────────

pkg_names() {   # pkg_names <제외 정규식> — 번들의 최상위 패키지 목록(TOP). 의존성은 apt/dnf 가 번들 저장소에서 푼다
    local skip=$1 n
    [[ -f "$PKGDIR/TOP" ]] || die "패키지 목록이 없습니다: $PKGDIR/TOP"
    while read -r n; do
        [[ $n =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]*$ ]] || die "패키지 이름 형식 오류: $n"
        [[ -n "$skip" && "$n" =~ $skip ]] && continue
        echo "$n"
    done < "$PKGDIR/TOP"
}

install_pkgs() {
    local -a names
    mapfile -t names < <(pkg_names "$1")
    [[ ${#names[@]} -gt 0 ]] || die "설치할 패키지가 없습니다: $PKGDIR"
    if [[ $OS == ubuntu22 ]]; then
        # 임시 저장소 목록은 /etc/apt 밖(root 0700 작업 디렉터리)에, 다른 저장소는 보지 않게
        local list=$WORK/siren-bundle.list parts=$WORK/apt-parts
        mkdir -p "$parts"
        echo "deb [trusted=yes] file:$PKGDIR ./" > "$list"
        local -a only=(-o "Dir::Etc::sourcelist=$list" -o "Dir::Etc::sourceparts=$parts" -o APT::Get::List-Cleanup=0 -o APT::Sandbox::User=root)
        apt-get "${only[@]}" update -q
        DEBIAN_FRONTEND=noninteractive apt-get "${only[@]}" install -y -q --no-install-recommends "${names[@]}"
    else
        # 번들 rpm 은 Rocky 서명 → gpgcheck. postgresql 모듈 스트림 걸러짐은 module_hotfixes 로
        dnf -y --disablerepo='*' --repofrompath="siren,$PKGDIR" --enablerepo=siren \
            --setopt=siren.gpgcheck=1 --setopt=siren.gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 \
            --setopt=siren.module_hotfixes=1 install "${names[@]}"
    fi
}

step "OS 패키지 설치 (번들, 네트워크 없이)"
[[ -d "$PKGDIR" ]] || die "패키지 디렉터리가 없습니다: $PKGDIR"
if [[ $DB_MODE == local ]]; then
    install_pkgs ''
elif [[ $OS == ubuntu22 ]]; then
    install_pkgs '^(postgresql|postgresql-[0-9]+|postgresql-contrib.*)$'      # 원격 DB: 클라이언트만
else
    install_pkgs '^(postgresql-server|postgresql-contrib|postgresql-upgrade.*)$'
fi
for cmd in "$PY" psql pg_dump nginx openssl rsyslogd curl logger setsid; do
    command -v "$cmd" >/dev/null || die "설치 후에도 없는 명령: $cmd (번들 패키지 확인)"
done

# ───────────── 3. PostgreSQL · DB · 롤 ─────────────

if [[ $DB_MODE == local && $UPGRADE -eq 0 ]]; then
    log "로컬 PostgreSQL 준비"
    if [[ $OS == rocky9 && ! -s /var/lib/pgsql/data/PG_VERSION ]]; then
        postgresql-setup --initdb
        # 기본 ident → 비밀번호(scram) 접속 (앱은 127.0.0.1 TCP)
        sed -ri 's/^(host\s+all\s+all\s+(127\.0\.0\.1\/32|::1\/128)\s+)ident$/\1scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
    fi
    systemctl enable --now postgresql
    for _ in $(seq 1 30); do runuser -u postgres -- pg_isready -q && break; sleep 1; done
fi

if [[ $UPGRADE -eq 0 ]]; then
    log "DB · 롤 만들기 ($DB_NAME · 소유자 $DB_OWNER · 앱 $DB_APP_USER)"
    { psql_set pw "$APP_DB_PW"; cat <<'SQL'
SELECT format('CREATE ROLE %I NOLOGIN', :'owner') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'owner') \gexec
SELECT format('CREATE ROLE %I LOGIN', :'app') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app') \gexec
SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', :'app', :'pw') \gexec
-- 관리자가 슈퍼유저가 아니어도 SET ROLE 로 소유자 권한을 쓸 수 있게
SELECT format('GRANT %I TO %I', :'owner', current_user)
 WHERE NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) \gexec
SELECT format('CREATE DATABASE %I OWNER %I ENCODING %L TEMPLATE template0', :'db', :'owner', 'UTF8')
 WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db') \gexec
SQL
    } | (cd /tmp && admin_psql postgres -v owner="$DB_OWNER" -v app="$DB_APP_USER" -v db="$DB_NAME")
    # public 스키마에 아무나 객체를 만들지 못하게 (SECURITY DEFINER 함수 보호). 회수가 안 되면 설치하지 않는다
    (cd /tmp && admin_psql "$DB_NAME" -v owner="$DB_OWNER") <<'SQL' || true
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('GRANT CREATE ON SCHEMA public TO %I', :'owner') \gexec
SQL
    open=$(cd /tmp && admin_psql "$DB_NAME" -tA -c "SELECT has_schema_privilege('public', 'public', 'CREATE')")
    [[ "$open" == f ]] || die "public 스키마의 CREATE 권한이 PUBLIC 에 열려 있습니다 — 스키마 소유자로 회수한 뒤 다시 실행하세요: REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO $DB_OWNER;"
fi

# ───────────── 4. 사용자 · 디렉터리 ─────────────

step "시스템 사용자 · 디렉터리"
getent group "$SVC_USER" >/dev/null || groupadd --system "$SVC_USER"
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --gid "$SVC_USER" --home-dir "$VAR" --shell /usr/sbin/nologin "$SVC_USER"
# siren 이 쓸 수 있는 디렉터리 안에서 root 가 링크를 따라가지 않게: 링크면 거부, 없을 때만 만든다
safe_dir() {   # safe_dir 경로 모드 소유자 그룹
    [[ -L "$1" ]] && die "심볼릭 링크라 거부합니다: $1"
    [[ -d "$1" ]] || install -d -m "$2" -o "$3" -g "$4" "$1"
}
safe_dir "$PREFIX" 0755 root root
safe_dir "$ETC" 0750 root root
safe_dir "$ETC/tls" 0700 root root
safe_dir "$BACKUP" 0700 root root
safe_dir "$VAR" 0750 "$SVC_USER" "$SVC_USER"
safe_dir "$VAR/uploads" 0700 "$SVC_USER" "$SVC_USER"

# ───────────── 5. 업그레이드: 중지 · 백업 ─────────────

if [[ $UPGRADE -eq 1 ]]; then
    log "서비스 중지 · DB 백업 (관리자 권한)"
    systemctl stop siren-partitions.timer "${UNITS[@]/%/.service}" 2>/dev/null || true
    dump=$BACKUP/$(date +%Y%m%d_%H%M%S).dump
    (cd /tmp && PGPASSWORD="$DB_ADMIN_PW" "${ADMIN_DUMP[@]}" -Fc -d "$DB_NAME") > "$dump" \
        || { rm -f "$dump"; systemctl start "${UNITS[@]/%/.service}" siren-partitions.timer || true
             die "DB 백업 실패 — 업그레이드를 멈추고 서비스를 다시 시작했습니다."; }
    log "백업: $dump"
fi

# ───────────── 6. 앱 · 가상환경 ─────────────

step "앱 설치 → $PREFIX/app"
umask 022
rm -rf "$PREFIX/app.new" "$PREFIX/venv.new"
cp -r "$B/app" "$PREFIX/app.new"
rm -rf "$PREFIX/app.new/backend/tests" "$PREFIX/app.new/backend/.env"
chown -R root:root "$PREFIX/app.new"      # root 가 만든 새 트리 (siren 소유 경로 아님)
chmod -R u=rwX,go=rX "$PREFIX/app.new"
"$PY" -I -m venv "$PREFIX/venv.new"
"$PREFIX/venv.new/bin/python" -I -m pip install --no-index --progress-bar off --find-links "$B/wheels" -r "$B/wheels/requirements.lock"
"$PREFIX/venv.new/bin/python" -I -m compileall -q "$PREFIX/app.new/backend" >/dev/null || true
for d in app venv; do
    rm -rf "$PREFIX/$d.prev"
    [[ -d "$PREFIX/$d" ]] && mv "$PREFIX/$d" "$PREFIX/$d.prev"
done
[[ $UPGRADE -eq 1 ]] && SWAPPED=1
mv "$PREFIX/app.new" "$PREFIX/app"
mv "$PREFIX/venv.new" "$PREFIX/venv"
rm -rf "$PREFIX/deploy" && cp -r "$B/deploy" "$PREFIX/deploy" && chown -R root:root "$PREFIX/deploy"
umask 077

# ───────────── 7. 설정 파일 ─────────────

if [[ $UPGRADE -eq 0 ]]; then
    log "설정 $ETC/siren.env (0600 root)"
    if [[ $DB_MODE == local ]]; then
        STORAGE=$([[ $OS == ubuntu22 ]] && echo /var/lib/postgresql || echo /var/lib/pgsql)
    else
        STORAGE=$VAR
    fi
    # 모든 값은 형식을 검사한 이름 · 숫자 · hex 라 EnvironmentFile 따옴표 처리가 필요 없다.
    # 0600 root:root — systemd 가 EnvironmentFile 을 root 로 읽어 서비스에 넘기므로 siren 사용자가 파일을 읽을 필요가 없다
    cat > "$ETC/siren.env" <<EOF
# SIREN SIEM 설정 (install.sh 생성). 바꾼 뒤: systemctl restart ${UNITS[*]}
SECRET_KEY=$(openssl rand -hex 32)
FLASK_DEBUG=0
APP_PROFILE=prod
APP_HOST=127.0.0.1
APP_PORT=$APP_PORT
SIREN_WEB_WORKERS=$WEB_WORKERS
SESSION_COOKIE_SECURE=1
DB_HOST=$DB_HOST
DB_PORT=$DB_PORT
DB_NAME=$DB_NAME
DB_USER=$DB_APP_USER
DB_PASSWORD=$APP_DB_PW
DB_OWNER=$DB_OWNER
UPLOAD_DIR=$VAR/uploads
UPLOAD_MAX_BYTES=52428800
SYSLOG_BIND=0.0.0.0
SYSLOG_PORT=$SYSLOG_PORT
SIREN_SYSLOG_ENABLED=1
REPORT_FONT_DIRS=/usr/share/fonts:/usr/local/share/fonts
STORAGE_PATH=$STORAGE
EOF
    chown root:root "$ETC/siren.env"; chmod 600 "$ETC/siren.env"
    cat > "$ETC/install.conf" <<EOF
OS=$OS
DB_MODE=$DB_MODE
DB_HOST=$DB_HOST
DB_PORT=$DB_PORT
DB_NAME=$DB_NAME
DB_APP_USER=$DB_APP_USER
DB_OWNER=$DB_OWNER
DB_ADMIN_USER=$DB_ADMIN_USER
SERVER_NAME=$SERVER_NAME
EOF
    chmod 600 "$ETC/install.conf"
fi

# ───────────── 8. 스키마 ─────────────

step "DB 스키마 적용"
# init_db.sh 는 SIREN_PSQL 을 공백으로 나눠 쓴다 — 들어가는 값은 위에서 형식(공백 없음)을 검사했다
SIREN_PSQL="${ADMIN_PSQL[*]}"
if [[ $UPGRADE -eq 1 ]]; then
    # 01 · 02 · 04 · 05 는 CREATE TABLE 이라 처음 한 번만. 나머지는 다시 실행해도 안전 (init_db.sh RERUN)
    (cd /tmp && PGPASSWORD="$DB_ADMIN_PW" SIREN_PSQL="$SIREN_PSQL" DB_USER="$DB_APP_USER" DB_OWNER="$DB_OWNER" \
        bash "$PREFIX/app/backend/database/init_db.sh" "$DB_NAME" --rerun)
else
    read -r -a ALL <<< "$(sed -n 's/^ALL=(\(.*\))$/\1/p' "$PREFIX/app/backend/database/init_db.sh")"
    (cd /tmp && PGPASSWORD="$DB_ADMIN_PW" SIREN_PSQL="$SIREN_PSQL" DB_USER="$DB_APP_USER" DB_OWNER="$DB_OWNER" \
        bash "$PREFIX/app/backend/database/init_db.sh" "$DB_NAME" "${ALL[@]}")
    # 보고서 글꼴: 번들이 알려 준 경로(pkgs/<os>/FONT_PATH), 없으면 OS 기본. 읽기 전용 설정이라 설치기가 넣는다
    [[ -s "$PKGDIR/FONT_PATH" ]] && FONT=$(head -1 "$PKGDIR/FONT_PATH")
    if [[ -f "$FONT" ]]; then
        (cd /tmp && app_psql -v font="$FONT") <<'SQL'
UPDATE system_setting SET setting_value = to_jsonb(:'font'::text), updated_at = now() WHERE setting_key = 'report.font_path';
SQL
    else
        warn "한글 글꼴이 없습니다: $FONT (PDF 보고서 생성 불가 — 글꼴 패키지 확인)"
    fi
    # 이 서버의 인증 로그(rsyslog → 127.0.0.1:514/TCP)를 받을 수집 대상
    (cd /tmp && app_psql -v host="$(hostname)") <<'SQL'
INSERT INTO collect_target (name, ip_address, description, log_type_code, collect_method, syslog_protocol, syslog_port, is_active)
SELECT 'SIEM 서버 (' || :'host' || ')', '127.0.0.1', 'install.sh: 이 서버의 인증 로그 (rsyslog 전달)', 'AUTH', 'SYSLOG', 'TCP', 514, TRUE
 WHERE NOT EXISTS (SELECT 1 FROM collect_target WHERE ip_address = '127.0.0.1' AND collect_method = 'SYSLOG' AND deleted_at IS NULL);
SQL
fi

# ───────────── 9. HTTPS ─────────────

if [[ $UPGRADE -eq 0 ]]; then
    log "HTTPS 인증서 $ETC/tls"
    if [[ $TLS_MODE == file ]]; then
        install -m 0644 -o root -g root "$TLS_CERT" "$ETC/tls/siren.crt"
        install -m 0600 -o root -g root "$TLS_KEY" "$ETC/tls/siren.key"
    else
        san="DNS:$SERVER_NAME"
        for ip in "${TLS_IP_LIST[@]}"; do ip=${ip// /}; [[ -n "$ip" ]] && san+=",IP:$ip"; done
        san+=",IP:127.0.0.1"
        openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
            -subj "/CN=$SERVER_NAME" -addext "subjectAltName=$san" \
            -keyout "$ETC/tls/siren.key" -out "$ETC/tls/siren.crt" 2>/dev/null
        chmod 600 "$ETC/tls/siren.key"; chmod 644 "$ETC/tls/siren.crt"
    fi
fi

# ───────────── 10. nginx ─────────────

step "nginx 설정"
hashes=$("$PREFIX/venv/bin/python" -I - "$PREFIX/app/frontend/dist/index.html" <<'PY'
import base64, hashlib, re, sys
html = open(sys.argv[1], encoding="utf-8").read()
inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)
print(" ".join("'sha256-%s'" % base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() for s in inline))
PY
)
[[ "$hashes" =~ ^[\'A-Za-z0-9+/=\ -]*$ ]] || die "CSP 해시 형식 오류"
umask 022
mkdir -p "$(dirname "$NGINX_INC")"
sed -e "s|@SCRIPT_HASHES@|$hashes|g" "$PREFIX/deploy/nginx/siren-headers.conf" > "$NGINX_INC"
sed -e "s|@SERVER_NAME@|$SERVER_NAME|g" -e "s|@APP_PORT@|$APP_PORT|g" -e "s|@BODY_MAX@|52m|g" \
    -e "s|@HEADERS@|$NGINX_INC|g" "$PREFIX/deploy/nginx/siren.conf" > "$NGINX_CONF"
umask 077
if [[ $OS == ubuntu22 ]]; then
    ln -sf "$NGINX_CONF" /etc/nginx/sites-enabled/siren.conf
    rm -f /etc/nginx/sites-enabled/default   # 기본 환영 페이지가 80 을 먼저 받지 않게 (원본은 sites-available 에 남음)
fi
if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
    log "SELinux: nginx → 127.0.0.1:$APP_PORT 프록시 · 정적 파일 라벨"
    if command -v semanage >/dev/null; then
        semanage port -a -t http_port_t -p tcp "$APP_PORT" 2>/dev/null || semanage port -m -t http_port_t -p tcp "$APP_PORT"
        # http_port_t 로 "연결"하려면 relay 불리언이 필요하다 (bind 와 달리 기본 거부). network_connect(모든 포트)보다 좁다
        setsebool -P httpd_can_network_relay 1
        semanage fcontext -a -t httpd_sys_content_t "$PREFIX/app/frontend/dist(/.*)?" 2>/dev/null \
            || semanage fcontext -m -t httpd_sys_content_t "$PREFIX/app/frontend/dist(/.*)?"
        semanage fcontext -a -t cert_t "$ETC/tls(/.*)?" 2>/dev/null || semanage fcontext -m -t cert_t "$ETC/tls(/.*)?"
        restorecon -R "$PREFIX/app/frontend/dist" "$ETC/tls"
    else
        warn "semanage 가 없어 setsebool httpd_can_network_connect 와 chcon 으로 대신합니다 (더 넓은 허용 · restorecon 하면 라벨이 풀림)"
        setsebool -P httpd_can_network_connect 1
        chcon -R -t httpd_sys_content_t "$PREFIX/app/frontend/dist"
    fi
fi
nginx -t 2>/dev/null || { nginx -t; die "nginx 설정 오류"; }
systemctl enable nginx >/dev/null 2>&1
systemctl reload nginx 2>/dev/null || systemctl restart nginx

# ───────────── 11. rsyslog ─────────────

step "rsyslog → 수집기 전달"
if ss -lntu 2>/dev/null | awk '{print $5}' | grep -Eq '(^|:)514$' && ! systemctl is-active -q siren-collector; then
    warn "다른 프로그램이 514 포트를 쓰고 있습니다 (rsyslog imudp/imtcp?). 수집기가 시작하지 못할 수 있습니다."
fi
install -m 0644 -o root -g root "$PREFIX/deploy/rsyslog/90-siren.conf" /etc/rsyslog.d/90-siren.conf
# 유지보수용 운영 로그 디렉터리: /var/log/siren/<서비스>.log (+ logrotate 90일)
LOGOWNER=root; id syslog >/dev/null 2>&1 && LOGOWNER=syslog          # Ubuntu rsyslog 는 syslog 사용자로 쓴다
LOGGROUP=root; getent group adm >/dev/null && LOGGROUP=adm
install -d -m 0750 -o "$LOGOWNER" -g "$LOGGROUP" /var/log/siren
install -m 0644 -o root -g root "$PREFIX/deploy/rsyslog/80-siren-files.conf" /etc/rsyslog.d/80-siren-files.conf
install -m 0644 -o root -g root "$PREFIX/deploy/rsyslog/siren.logrotate" /etc/logrotate.d/siren
command -v restorecon >/dev/null && restorecon -R /var/log/siren 2>/dev/null || true
rsyslogd -N1 >/dev/null 2>&1 || warn "rsyslog 설정 검사 실패 (rsyslogd -N1 로 확인)"
systemctl restart rsyslog

# ───────────── 12. 방화벽 ─────────────

if [[ ${OPEN_FIREWALL:-yes} == yes && $UPGRADE -eq 0 ]]; then
    if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
        log "ufw: 80 · 443 · 514/tcp · 514/udp"
        for r in 80/tcp 443/tcp 514/tcp 514/udp; do ufw allow "$r" >/dev/null; done
    elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
        log "firewalld: http · https · 514/tcp · 514/udp"
        # --add-service 와 --add-port 는 한 번에 섞어 쓸 수 없다
        firewall-cmd -q --permanent --add-service=http --add-service=https
        firewall-cmd -q --permanent --add-port=514/tcp --add-port=514/udp
        firewall-cmd -q --reload
    else
        log "켜진 방화벽 없음 — 건너뜀"
    fi
fi

# ───────────── 13. systemd ─────────────

# SIEM 자체 운영 로그(웹 API 호출 · 오류 · 수집기 · 파서 · 탐지기)는 journald 에 남는다.
# Rocky 기본값은 메모리 보관(재부팅하면 사라짐)이라 디스크 보관 + 보관 한도를 건다.
log "운영 로그 보관: journald 디스크 보관 (최대 2GB · 1년)"
install -d -m 0755 /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/50-siren.conf <<'JEOF'
# siren install.sh — SIEM 운영 로그(journalctl -u siren-*) 를 재부팅 후에도 보관
[Journal]
Storage=persistent
SystemMaxUse=2G
MaxRetentionSec=1year
JEOF
chmod 0644 /etc/systemd/journald.conf.d/50-siren.conf
install -d -m 2755 -g systemd-journal /var/log/journal 2>/dev/null || install -d -m 2755 /var/log/journal
systemctl restart systemd-journald
journalctl --flush >/dev/null 2>&1 || true
systemctl restart rsyslog   # journald 저장소가 바뀌면 rsyslog imjournal(Rocky)이 읽기를 멈춘다 → 다시 붙인다

step "서비스 등록 · 시작"
for u in "${UNITS[@]}" siren-partitions; do
    install -m 0644 -o root -g root "$PREFIX/deploy/systemd/$u.service" "/etc/systemd/system/$u.service"
done
install -m 0644 -o root -g root "$PREFIX/deploy/systemd/siren-partitions.timer" /etc/systemd/system/siren-partitions.timer
systemctl daemon-reload
systemctl enable -q "${UNITS[@]/%/.service}" siren-partitions.timer
systemctl restart "${UNITS[@]/%/.service}"
systemctl start siren-partitions.timer
systemctl start siren-partitions.service || warn "파티션 미리 만들기 실패 (journalctl -u siren-partitions)"
SWAPPED=0   # 여기까지 오면 되돌리지 않는다

# ───────────── 14. 첫 관리자 ─────────────

if [[ $UPGRADE -eq 0 && $ADMIN_LATER == yes ]]; then
    log "관리자 계정은 나중에: sudo $PREFIX/deploy/create-admin.sh $ADMIN_LOGIN"
elif [[ $UPGRADE -eq 0 ]]; then
    log "첫 관리자 계정: $ADMIN_LOGIN"
    # siren.env 를 셸로 읽지 않고 필요한 키만 (값은 형식 검사된 것)
    mapfile -t envs < <(grep -E '^(SECRET_KEY|DB_HOST|DB_PORT|DB_NAME|DB_USER|DB_PASSWORD|APP_PROFILE|SIREN_SYSLOG_ENABLED)=[A-Za-z0-9_.:@%+,/=~^!*&()-]*$' "$ETC/siren.env")
    # 비밀번호는 명령줄이 아니라 표준 입력으로. setsid 로 제어 터미널을 떼야 click(getpass)이 표준 입력을 읽는다
    if ! printf '%s\n%s\n' "$ADMIN_PW" "$ADMIN_PW" \
        | (cd "$PREFIX/app/backend" && env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 "${envs[@]}" \
            setsid -w "$PREFIX/venv/bin/python" -I -m flask --app run create-admin "$ADMIN_LOGIN" \
                --name "$ADMIN_NAME" --role ADMIN); then
        warn "관리자 생성 실패 (비밀번호 정책?) — 다시: sudo $PREFIX/deploy/create-admin.sh $ADMIN_LOGIN"
    fi
fi

# ───────────── 15. 확인 ─────────────

step "설치 확인"
fail=0
for u in "${UNITS[@]}" nginx rsyslog; do
    if systemctl is-active -q "$u"; then echo "  [정상] $u"; else echo "  [실패] $u  (journalctl -u $u)"; fail=1; fi
done
# 방금 시작한 서비스가 포트를 열 때까지 기다린다 (느린 VM 에서 gunicorn · 수집기 준비 전에 점검하면 실패로 보임)
for _ in $(seq 1 60); do
    ss -ltn | grep -q "127.0.0.1:$APP_PORT " && ss -ltn | grep -q ":$SYSLOG_PORT " && break
    sleep 1
done
ok=0
for _ in $(seq 1 30); do
    curl -fsk --max-time 5 https://127.0.0.1/api/health | grep -q '"ok"' && { ok=1; break; }
    sleep 1
done
if [[ $ok -eq 1 ]]; then
    echo "  [정상] https://127.0.0.1/api/health"
else
    echo "  [실패] https://127.0.0.1/api/health"; fail=1
fi
token="siren-install-check-$(openssl rand -hex 6)"
logger -p authpriv.notice -t siren-install "$token"
found=0
for _ in $(seq 1 60); do
    n=$(cd /tmp && app_psql -tA -c "SELECT count(*) FROM raw_log WHERE received_at > now() - interval '10 minutes' AND raw_message LIKE '%$token%'" 2>/dev/null || echo 0)
    [[ "${n// /}" =~ ^[1-9] ]] && { found=1; break; }
    sleep 1
done
if [[ $found -eq 1 ]]; then echo "  [정상] logger → rsyslog → 수집기 → raw_log"; else echo "  [실패] 시험 로그가 raw_log 에 없음 ($token)"; fail=1; fi

cat <<EOF

────────────────────────────────────────
 SIREN SIEM $(cat "$PREFIX/app/VERSION" 2>/dev/null || true) $([[ $UPGRADE -eq 1 ]] && echo 업그레이드 || echo 설치) $([[ $fail -eq 0 ]] && echo 완료 || echo '완료 (확인 실패 항목 있음)')
 웹:        https://$SERVER_NAME/
 Syslog:    $SYSLOG_PORT/udp · $SYSLOG_PORT/tcp (수집 대상으로 등록한 서버만 받음)
 DB:        $DB_MODE $DB_HOST:$DB_PORT/$DB_NAME
 설정:      $ETC/siren.env (0600) · 인증서 $ETC/tls · 백업 $BACKUP
 로그:      journalctl -u siren-web -u siren-collector -u siren-parser -u siren-detector
────────────────────────────────────────
EOF
exit "$fail"

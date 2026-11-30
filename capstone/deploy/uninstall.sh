#!/usr/bin/env bash
# SIREN SIEM 제거
#
#   sudo /opt/siren/deploy/uninstall.sh            # 프로그램만 제거 (DB · /etc/siren · /var/lib/siren 은 남김)
#   sudo /opt/siren/deploy/uninstall.sh --purge    # 모두 제거: DB · 롤 · 설정 · 데이터 · siren 사용자 (되돌릴 수 없음)
#
# 원격 DB 를 지울 때 관리자 비밀번호는 묻거나 환경변수 SIREN_DB_ADMIN_PASSWORD 로 준다.
set -euo pipefail

PREFIX=/opt/siren
ETC=/etc/siren
VAR=/var/lib/siren
BACKUP=/var/backups/siren
UNITS=(siren-web siren-collector siren-parser siren-detector siren-partitions)
PURGE=0

log()  { printf '\n\033[1m[siren]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[경고]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[오류]\033[0m %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
    --purge) PURGE=1 ;;
    "") ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "알 수 없는 옵션: $1" ;;
esac
[[ $EUID -eq 0 ]] || die "root 로 실행하세요 (sudo)."

# 설치 때 남긴 값 (비밀이 아닌 것만)
declare -A CONF=()
if [[ -f "$ETC/install.conf" ]]; then
    while IFS='=' read -r k v; do [[ "$k" =~ ^[A-Z_]+$ ]] && CONF[$k]=$v; done < "$ETC/install.conf"
fi

if [[ $PURGE -eq 1 ]]; then
    [[ -t 0 ]] || die "--purge 는 터미널에서 확인을 받아야 합니다."
    echo "다음을 모두 지웁니다 (되돌릴 수 없음):"
    echo "  DB ${CONF[DB_NAME]:-?} (${CONF[DB_MODE]:-?} ${CONF[DB_HOST]:-?}) · 롤 ${CONF[DB_APP_USER]:-?} · ${CONF[DB_OWNER]:-?}"
    echo "  $ETC (설정 · 인증서) · $VAR (업로드) · $BACKUP (DB 백업) · 시스템 사용자 siren"
    read -r -p "계속하려면 DB 이름(${CONF[DB_NAME]:-siren})을 그대로 입력하세요: " typed
    [[ "$typed" == "${CONF[DB_NAME]:-siren}" ]] || die "입력이 다릅니다. 취소합니다."
fi

log "서비스 중지 · 등록 해제"
systemctl disable --now siren-partitions.timer 2>/dev/null || true
for u in "${UNITS[@]}"; do
    systemctl disable --now "$u.service" 2>/dev/null || true
    rm -f "/etc/systemd/system/$u.service"
done
rm -f /etc/systemd/system/siren-partitions.timer
systemctl daemon-reload

log "nginx · rsyslog 설정 제거"
rm -f /etc/nginx/sites-enabled/siren.conf /etc/nginx/sites-available/siren.conf /etc/nginx/conf.d/siren.conf \
      /etc/nginx/snippets/siren-headers.conf /etc/nginx/siren-headers.conf
if command -v nginx >/dev/null && nginx -t 2>/dev/null; then systemctl reload nginx 2>/dev/null || true; fi
rm -f /etc/rsyslog.d/90-siren.conf
rm -f /etc/rsyslog.d/80-siren-files.conf /etc/logrotate.d/siren   # /var/log/siren 의 로그는 남긴다
rm -f /etc/systemd/journald.conf.d/50-siren.conf && systemctl restart systemd-journald 2>/dev/null || true   # 이미 쌓인 journal 은 남긴다
systemctl restart rsyslog 2>/dev/null || true
if command -v semanage >/dev/null; then
    semanage fcontext -d "$PREFIX/app/frontend/dist(/.*)?" 2>/dev/null || true
    semanage fcontext -d "$ETC/tls(/.*)?" 2>/dev/null || true
    semanage port -d -t http_port_t -p tcp 31345 2>/dev/null || true
fi

log "프로그램 제거 ($PREFIX)"
rm -rf "$PREFIX"

if [[ $PURGE -eq 0 ]]; then
    log "완료. 남긴 것: DB ${CONF[DB_NAME]:-} · $ETC · $VAR · $BACKUP (다시 설치하면 이어서 쓴다. 모두 지우려면 --purge)"
    echo "방화벽 규칙(80 · 443 · 514)은 그대로입니다."
    exit 0
fi

log "DB · 롤 삭제"
db=${CONF[DB_NAME]:-}; app=${CONF[DB_APP_USER]:-}; owner=${CONF[DB_OWNER]:-}
if [[ -n "$db" ]]; then
    if [[ ${CONF[DB_MODE]:-local} == local ]]; then
        psql_cmd=(runuser -u postgres -- psql)
    else
        if [[ -z "${SIREN_DB_ADMIN_PASSWORD:-}" ]]; then
            read -r -s -p "원격 DB 관리자(${CONF[DB_ADMIN_USER]}) 비밀번호: " SIREN_DB_ADMIN_PASSWORD; echo
        fi
        export PGPASSWORD=$SIREN_DB_ADMIN_PASSWORD
        psql_cmd=(psql -h "${CONF[DB_HOST]}" -p "${CONF[DB_PORT]}" -U "${CONF[DB_ADMIN_USER]}")
    fi
    (cd /tmp && "${psql_cmd[@]}" -X -q -v ON_ERROR_STOP=1 -d postgres -v db="$db" -v app="$app" -v owner="$owner") <<'SQL' \
        || warn "DB · 롤 삭제 실패 — 직접 지우세요 (DROP DATABASE · DROP ROLE)"
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'db' AND pid <> pg_backend_pid();
SELECT format('DROP DATABASE IF EXISTS %I', :'db') \gexec
SELECT format('DROP ROLE IF EXISTS %I', :'app') WHERE :'app' <> '' \gexec
SELECT format('DROP ROLE IF EXISTS %I', :'owner') WHERE :'owner' <> '' \gexec
SQL
fi

log "설정 · 데이터 · 사용자 제거"
rm -rf "$ETC" "$VAR" /var/log/siren "$BACKUP"
id siren >/dev/null 2>&1 && userdel siren 2>/dev/null || true
getent group siren >/dev/null && groupdel siren 2>/dev/null || true
log "완료. OS 패키지(PostgreSQL · nginx 등)와 방화벽 규칙은 그대로입니다."

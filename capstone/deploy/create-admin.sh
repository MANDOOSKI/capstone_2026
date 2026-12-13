#!/usr/bin/env bash
# siren 웹 관리자 계정 만들기 (설치 뒤 언제든). 사용: sudo /opt/siren/deploy/create-admin.sh [아이디] [표시 이름]
# 비밀번호는 터미널에서 직접 입력한다 (명령줄 · 파일에 남기지 않는다).
set -euo pipefail
PREFIX=/opt/siren
ETC=/etc/siren
PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID -eq 0 ]] || { echo "root 로 실행하세요 (sudo)." >&2; exit 1; }
LOGIN=${1:-admin}
NAME=${2:-관리자}
[[ "$LOGIN" =~ ^[A-Za-z0-9._-]{3,50}$ ]] || { echo "아이디 형식 오류: $LOGIN" >&2; exit 1; }
mapfile -t envs < <(grep -E '^(SECRET_KEY|DB_HOST|DB_PORT|DB_NAME|DB_USER|DB_PASSWORD|APP_PROFILE|SIREN_SYSLOG_ENABLED)=[A-Za-z0-9_.:@%+,/=~^!*&()-]*$' "$ETC/siren.env")
cd "$PREFIX/app/backend"
exec env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 "${envs[@]}" \
    "$PREFIX/venv/bin/python" -I -m flask --app run create-admin "$LOGIN" --name "$NAME" --role ADMIN

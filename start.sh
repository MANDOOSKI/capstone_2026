#!/usr/bin/env bash
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
python_path="${SIEM_PYTHON:-$project_root/.venv/bin/python}"
if [[ ! -x "$python_path" ]]; then
  echo '오류: .venv/bin/python이 없습니다. 가상환경과 backend/requirements.txt 의존성을 먼저 준비하세요.' >&2
  exit 1
fi
exec "$python_path" "$project_root/scripts/manage.py" start "$@"

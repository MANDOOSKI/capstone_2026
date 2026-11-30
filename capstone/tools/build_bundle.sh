#!/usr/bin/env bash
# siren 오프라인 설치 번들 만들기
#
# 어디서: 대상과 같은 OS(ubuntu 22.04 또는 rocky 9)의 "깨끗한" 빌드 VM, 인터넷 연결 필요.
#         OS 패키지 의존성은 빌드 VM 의 패키지 관리자로 풀기 때문에 대상 OS 와 같아야 한다.
# 누가:   sudo 가능한 일반 사용자 (apt-get update · dnf module enable 에만 sudo 사용)
# 결과:   <out>/siren-<VERSION>-<os>.tar.gz
#           siren-<VERSION>-<os>/
#             install.sh            deploy/install.sh 복사본
#             app/VERSION
#             app/backend/          git 추적 파일만 (tests · requirements-dev.txt 제외)
#             app/frontend/dist/    npm ci && npm run build 결과
#             wheels/               requirements.txt 의 바이너리 wheel (대상 파이썬용)
#             pkgs/<os>/            OS 패키지 + 전체 의존성 + 로컬 저장소 색인 (Packages.gz / repodata)
#             pkgs/<os>/FONT_PATH   Noto Sans CJK TTC 설치 경로 (보고서 글꼴 설정에 쓴다)
#             deploy/               capstone/deploy
#             SHA256SUMS
#
# 사전 준비 (빌드 VM)
#   공통:    git, tar, gzip, sha256sum, Node.js 20.19+ 또는 22.12+ (vite 7), npm
#   ubuntu22: python3.10 python3.10-venv dpkg-dev       (sudo apt-get install -y ...)
#   rocky9:   python3.11 python3.11-pip dnf-plugins-core createrepo_c
#
# 사용법: tools/build_bundle.sh [--os ubuntu22|rocky9] [--out DIR] [--worktree]
#   --os        기본값은 /etc/os-release 로 자동 판별
#   --out       기본값 <repo>/dist
#   --worktree  HEAD 대신 작업 트리의 git 추적 파일(스테이징 포함, 미추적 제외)로 만든다 (커밋 전 시험용)
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CAPSTONE=$(cd "$SCRIPT_DIR/.." && pwd)                  # capstone/
REPO=$(git -C "$CAPSTONE" rev-parse --show-toplevel)
PREFIX=$(git -C "$CAPSTONE" rev-parse --show-prefix)    # 저장소 루트 기준 capstone/ 경로
PREFIX=${PREFIX%/}
PATHSPEC=${PREFIX:-.}

OS=""
OUT="$REPO/dist"
WORKTREE=0

die()  { echo "오류: $*" >&2; exit 1; }
info() { echo "==> $*"; }
warn() { echo "경고: $*" >&2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --os) OS=${2:-}; shift 2 ;;
    --out) OUT=${2:-}; shift 2 ;;
    --worktree) WORKTREE=1; shift ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) die "알 수 없는 옵션: $1 (--help 참고)" ;;
  esac
done

# ───── OS 판별 ─────
# os-release 의 VERSION · NAME 변수와 섞이지 않게 하위 셸에서 읽는다
HOST_OS=$(. /etc/os-release; case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04) echo ubuntu22 ;;
  rocky:9*|rhel:9*|almalinux:9*) echo rocky9 ;;
  *) echo "unknown(${PRETTY_NAME:-?})" ;;
esac)
[ -n "$OS" ] || OS=$HOST_OS
case "$OS" in ubuntu22|rocky9) ;; *) die "--os 는 ubuntu22 또는 rocky9 입니다 (이 VM: $HOST_OS)" ;; esac
[ "$OS" = "$HOST_OS" ] || die "대상($OS)과 빌드 VM($HOST_OS)의 OS 가 다릅니다. 패키지 의존성은 같은 OS 에서만 정확히 풀립니다."

if [ "$OS" = ubuntu22 ]; then
  PY=python3.10
  OS_PKGS=(postgresql-14 postgresql-client-14 nginx python3.10 python3.10-venv openssl rsyslog fonts-noto-cjk curl)
  NEED=(git tar gzip sha256sum node npm "$PY" apt-get apt-cache dpkg-scanpackages dpkg-deb)
else
  PY=python3.11
  OS_PKGS=(postgresql-server postgresql nginx python3.11 python3.11-pip openssl rsyslog google-noto-sans-cjk-ttc-fonts policycoreutils-python-utils)
  NEED=(git tar gzip sha256sum node npm "$PY" dnf createrepo_c rpm)
fi

# ───── 사전 조건 ─────
for c in "${NEED[@]}"; do command -v "$c" >/dev/null 2>&1 || die "'$c' 가 없습니다. 파일 머리말의 사전 준비를 확인하세요."; done
"$PY" -m venv --help >/dev/null 2>&1 || die "$PY 의 venv 모듈이 없습니다 (ubuntu: python3.10-venv)"
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
[ "$NODE_MAJOR" -ge 20 ] || die "Node.js 20.19+ 또는 22.12+ 가 필요합니다 (현재 $(node --version))"
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else command -v sudo >/dev/null || die "sudo 가 필요합니다"; SUDO=sudo; fi

BVERSION=$(git -C "$REPO" show "HEAD:${PREFIX:+$PREFIX/}backend/VERSION" 2>/dev/null || true)
[ "$WORKTREE" -eq 0 ] || BVERSION=$(cat "$CAPSTONE/backend/VERSION")
BVERSION=$(echo "$BVERSION" | tr -d '[:space:]')
[ -n "$BVERSION" ] || die "backend/VERSION 을 읽지 못했습니다"
if [ "$WORKTREE" -eq 0 ] && [ -n "$(git -C "$REPO" status --porcelain -- "$PATHSPEC")" ]; then
  warn "커밋되지 않은 변경이 있습니다. 번들은 HEAD($(git -C "$REPO" rev-parse --short HEAD)) 기준입니다."
fi

BUNDLE="siren-$BVERSION-$OS"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$BUNDLE"
SRC="$WORK/src"
mkdir -p "$STAGE/app" "$STAGE/wheels" "$STAGE/pkgs/$OS" "$SRC"
info "번들 $BUNDLE 만들기 (작업 폴더 $WORK)"

# ───── 1. 소스 (git 추적 파일만) ─────
info "소스 추출 ($([ "$WORKTREE" -eq 1 ] && echo 작업 트리 || echo HEAD))"
if [ "$WORKTREE" -eq 1 ]; then
  (cd "$REPO" && git ls-files -z -- "$PATHSPEC" | tar --null -T - -cf -) | tar -xf - -C "$SRC"
else
  git -C "$REPO" archive --format=tar HEAD -- "$PATHSPEC" | tar -xf - -C "$SRC"
fi
S="$SRC/${PREFIX:-.}"
[ -d "$S/backend" ] || die "backend 를 찾지 못했습니다"
[ -f "$S/deploy/install.sh" ] || die "deploy/install.sh 가 없습니다 (커밋 전이면 git add 후 --worktree)"

cp -a "$S/backend" "$STAGE/app/backend"
rm -rf "$STAGE/app/backend/tests" "$STAGE/app/backend/requirements-dev.txt" "$STAGE/app/backend/.env"
find "$STAGE/app/backend" -name __pycache__ -type d -prune -exec rm -rf {} +
echo "$BVERSION" > "$STAGE/app/VERSION"
cp -a "$S/deploy" "$STAGE/deploy"
cp "$S/deploy/install.sh" "$STAGE/install.sh"
chmod +x "$STAGE/install.sh"

# ───── 2. 프런트엔드 빌드 ─────
info "프런트엔드 빌드 (npm ci && npm run build)"
(cd "$S/frontend" && npm ci --no-audit --no-fund && npm run build)
mkdir -p "$STAGE/app/frontend"
cp -a "$S/frontend/dist" "$STAGE/app/frontend/dist"

# ───── 3. 파이썬 wheel ─────
# 대상과 같은 OS · 같은 파이썬에서 받으므로 플랫폼 태그를 따로 지정하지 않는다.
# 배포된 바이너리 wheel 만 받는다(--only-binary). wheel 이 없는 패키지가 있을 때만 여기(빌드 VM)서 sdist 를 wheel 로 만든다.
# 어느 쪽이든 번들에는 .whl 만 들어가고, 설치 쪽은 --no-index 로 이 wheel 만 쓴다 (대상에 컴파일러 · 인터넷 불필요)
info "파이썬 wheel ($PY)"
REQ="$STAGE/app/backend/requirements.txt"
W="$STAGE/wheels"
"$PY" -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install --quiet --upgrade pip wheel
if ! "$WORK/venv/bin/pip" wheel --only-binary=:all: --wheel-dir "$W" -r "$REQ"; then
  warn "바이너리 wheel 이 없는 패키지가 있어 빌드 VM 에서 소스로 wheel 을 만듭니다 (컴파일러가 필요할 수 있음)"
  "$WORK/venv/bin/pip" wheel --wheel-dir "$W" -r "$REQ" || die "wheel 을 만들지 못했습니다. 위 pip 오류의 패키지를 확인하세요."
fi
if ls "$W" | grep -v '\.whl$' >/dev/null; then die "wheel 이 아닌 파일이 섞였습니다: $(ls "$W" | grep -v '\.whl$' | tr '\n' ' ')"; fi
# 고정 목록: wheels/ 의 모든 wheel(전이 의존성 포함)을 name==version 으로 (파일 이름: 이름-버전-...whl)
for f in "$W"/*.whl; do
  b=$(basename "$f")
  echo "$(echo "${b%%-*}" | tr '[:upper:]_' '[:lower:]-')==$(echo "$b" | cut -d- -f2)"
done | sort -u > "$W/requirements.lock"
[ "$(wc -l < "$W/requirements.lock")" -eq "$(ls "$W"/*.whl | wc -l)" ] \
  || die "같은 패키지의 wheel 이 여러 버전 있습니다: $(cut -d= -f1 "$W/requirements.lock" | uniq -d | tr '\n' ' ')"
# 오프라인 설치 시험: 설치 쪽과 같게 lock 으로, 인터넷 없이. requirements.txt 를 함께 줘서 lock 이 앱 요구를 만족하는지도 확인
"$PY" -m venv "$WORK/venv-check"
"$WORK/venv-check/bin/pip" install --quiet --no-index --only-binary=:all: --find-links "$W" -r "$W/requirements.lock" -r "$REQ" \
  || die "wheels/requirements.lock 만으로 설치되지 않습니다"
"$WORK/venv-check/bin/pip" check || die "설치한 패키지의 의존성이 맞지 않습니다 (pip check)"

# ───── 4. OS 패키지 + 의존성 ─────
PK="$STAGE/pkgs/$OS"
mkdir -p "$PK"
printf '%s\n' "${OS_PKGS[@]}" > "$PK/TOP"   # 설치기가 이 이름만 설치하고 의존성은 패키지 관리자가 번들 안에서 푼다
if [ "$OS" = ubuntu22 ]; then
  # 설치돼 있는 패키지는 --download-only 가 건너뛰므로 쓰지 않는다.
  # apt-cache depends --recurse 로 (설치 여부와 무관하게) 의존성 전체 이름을 얻고 apt-get download 로 받는다.
  # Recommends 는 제외 (설치 쪽도 --no-install-recommends). 가상 패키지(<...>)와 실제 레코드가 없는 이름은 건너뛴다.
  info "apt 색인 갱신 (sudo)"
  $SUDO apt-get update
  info "apt 의존성 계산"
  mapfile -t ALL < <(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
      --no-breaks --no-replaces --no-enhances "${OS_PKGS[@]}" | grep '^[a-zA-Z0-9]' | sort -u)
  REAL=()
  for p in "${ALL[@]}"; do
    # grep -q 는 일찍 끝나 apt-cache 가 SIGPIPE 를 받고, pipefail 때문에 조건이 거짓이 된다 → 출력을 먼저 받는다
    rec=$(apt-cache show --no-all-versions "$p" 2>/dev/null || true)
    if [[ $rec == *$'\nPackage:'* || $rec == Package:* ]]; then REAL+=("$p"); fi
  done
  info "deb ${#REAL[@]}개 받기"
  # 출처 기록: 서명된 apt 저장소의 URI · 파일 · 크기 · 해시 ('URI' 파일 크기 SHA256:...)
  apt-get download --print-uris "${REAL[@]}" > "$PK/MANIFEST"
  (cd "$PK" && apt-get download "${REAL[@]}")
  for p in "${OS_PKGS[@]}"; do ls "$PK/${p}_"*.deb >/dev/null 2>&1 || die "필수 패키지를 받지 못했습니다: $p"; done
  # 대상에서 file: 저장소로 쓰도록 색인 생성: deb [trusted=yes] file:<번들>/pkgs/ubuntu22 ./
  (cd "$PK" && dpkg-scanpackages --multiversion . /dev/null | gzip -9c > Packages.gz)
  FONT=$(dpkg-deb -c "$PK"/fonts-noto-cjk_*.deb | awk '{print $NF}' | grep '/NotoSansCJK-Regular\.ttc$' | head -1 | sed 's#^\.##')
else
  # --alldeps: 빌드 VM 에 이미 설치된 의존성도 받는다 (깨끗한 VM 이어도 기본 설치분이 빠지지 않게)
  info "postgresql:15 모듈 스트림 활성화 (sudo)"
  $SUDO dnf -y module reset postgresql
  $SUDO dnf -y module enable postgresql:15
  for p in "${OS_PKGS[@]}"; do
    [ -n "$(dnf -q repoquery --latest-limit 1 "$p" 2>/dev/null)" ] || die "패키지 이름을 확인하세요(저장소에 없음): $p  (dnf search 로 확인)"
  done
  info "rpm 과 전체 의존성 받기"
  dnf download --resolve --alldeps --destdir "$PK" "${OS_PKGS[@]}"
  # 같은 소스 rpm 에서 나온 "형제" 패키지도 받는다. 예: 번들의 audit-libs 가 최신이면 대상에 이미 깔린 audit 이
  # 옛 audit-libs 를 정확한 버전으로 요구해 충돌한다 → 대상(=빌드 VM 과 같은 최소 설치)에 깔린 형제의 최신판도 넣어 함께 올린다
  info "같은 소스 rpm 의 설치된 형제 패키지 받기"
  mapfile -t SRCS < <(rpm -qp --qf '%{SOURCERPM}\n' "$PK"/*.rpm 2>/dev/null | sed -E 's/-[^-]+-[^-]+\.src\.rpm$//' | sort -u)
  mapfile -t SIBS < <(rpm -qa --qf '%{NAME} %{SOURCERPM}\n' | sed -E 's/-[^-]+-[^-]+\.src\.rpm$//' \
      | awk 'NR==FNR { want[$1]; next } ($2 in want) { print $1 }' <(printf '%s\n' "${SRCS[@]}") - | sort -u)
  # 저장소에 없는 형제(예: 옛 rsyslog-logrotate)는 빼고 받는다
  mapfile -t SIBS < <(dnf -q repoquery --latest-limit 1 --qf "%{name}" "${SIBS[@]}" 2>/dev/null | sort -u)
  [ "${#SIBS[@]}" -gt 0 ] && dnf download --destdir "$PK" "${SIBS[@]}"
  for p in "${OS_PKGS[@]}"; do
    ls "$PK/$p"-[0-9]*.rpm >/dev/null 2>&1 || die "필수 패키지를 받지 못했습니다: $p"
  done
  # 서명 검증: 모든 rpm 이 Rocky 키로 서명돼 있어야 한다 (키가 rpmdb 에 없으면 들여온다)
  ROCKY_KEY=/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
  if ! rpm -q gpg-pubkey >/dev/null 2>&1; then
    [ -f "$ROCKY_KEY" ] || die "Rocky 서명 키가 없습니다: $ROCKY_KEY"
    info "Rocky 서명 키 들여오기 (sudo)"
    $SUDO rpm --import "$ROCKY_KEY"
  fi
  info "rpm 서명 검증 (rpm -K)"
  BAD=0
  for f in "$PK"/*.rpm; do
    out=$(LC_ALL=C rpm -K "$f" 2>&1 || true)
    case "$out" in
      *"digests signatures OK"*) ;;
      *) echo "  서명 불일치: $out" >&2; BAD=1 ;;
    esac
  done
  [ "$BAD" -eq 0 ] || die "서명 검증에 실패한 rpm 이 있습니다"
  # 출처 기록: 이름 · 버전 · 아키텍처 · 서명 키
  rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH} %{SIGPGP:pgpsig}\n' "$PK"/*.rpm 2>/dev/null | sort > "$PK/MANIFEST"
  # 대상: dnf --disablerepo='*' --repofrompath=siren,<번들>/pkgs/rocky9 --enablerepo=siren install ...
  # 모듈 메타데이터(modules.yaml)는 넣지 않는다 → 이 저장소의 postgresql 15 rpm 은 일반 패키지로 취급된다
  createrepo_c --quiet "$PK"
  FONT=$(rpm -qlp "$PK"/google-noto-sans-cjk-ttc-fonts-*.rpm 2>/dev/null | grep '/NotoSansCJK-Regular\.ttc$' | head -1)
fi
[ -n "$FONT" ] || die "Noto Sans CJK TTC(NotoSansCJK-Regular.ttc) 경로를 패키지에서 찾지 못했습니다"
echo "$FONT" > "$PK/FONT_PATH"
info "보고서 글꼴 경로: $FONT (TTC 면 번호 1 = KR)"

# ───── 5. 권한 · 체크섬 · 압축 ─────
# 권한 정리: 디렉터리 0755, 파일 0644, 스크립트(*.sh · #! 로 시작) 0755. 소유자는 tar 에서 root(0:0)
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
find "$STAGE" -type f \( -name '*.sh' -o -path '*/deploy/*' \) -print0 | while IFS= read -r -d '' f; do
  if [[ "$f" == *.sh ]] || [ "$(head -c2 "$f")" = '#!' ]; then chmod 0755 "$f"; fi
done
chmod 0755 "$STAGE/install.sh"
info "SHA256SUMS"
(cd "$STAGE" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
chmod 0644 "$STAGE/SHA256SUMS"
info "압축"
tar -C "$WORK" --owner=0 --group=0 --numeric-owner --sort=name -czf "$OUT/$BUNDLE.tar.gz" "$BUNDLE"
(cd "$OUT" && sha256sum "$BUNDLE.tar.gz" > "$BUNDLE.tar.gz.sha256")
info "완료: $OUT/$BUNDLE.tar.gz ($(du -h "$OUT/$BUNDLE.tar.gz" | cut -f1))"
info "해시: $OUT/$BUNDLE.tar.gz.sha256  ($(cut -d' ' -f1 "$OUT/$BUNDLE.tar.gz.sha256"))"
echo "알림: 이 해시는 번들과 다른 경로(메일 · 메신저 · 문서 등)로 따로 전달하세요. 같은 경로로 보내면 위변조를 막지 못합니다."

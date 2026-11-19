# 경보기 SIEM — 인증 관리

React + Vite, Flask, PostgreSQL 16 기반 로컬 개발 프로젝트입니다.
구현 기준은 `docs/경보기_SIEM_WBS_인증테이블_연계.xlsx`의 `WBS(기능 상세)` 시트입니다. 이 시트는 인증 관리(WBS 1.1–1.4)를 다룹니다.

## 환경설정

프로젝트 루트의 `.env`에 PostgreSQL 접속 정보를 입력합니다. `.env.example`은 공유용 양식이며 `.env`는 Git 제외 대상입니다.

```dotenv
DB_HOST=127.0.0.1
DB_PORT=5432
DB_NAME=siem
DB_USER=siem
DB_PASSWORD='실제 비밀번호'
BACKEND_PORT=5000
COOKIE_SECURE=false
```

`#`, 공백 등 특수문자가 포함된 비밀번호는 따옴표로 감쌉니다. `DATABASE_URL` 환경변수가 있으면 개별 DB 설정보다 우선합니다. `.env` 변경 후 백엔드를 재시작합니다. DB 계정은 대상 DB와 public 스키마에 테이블 생성·조회·변경 권한이 필요합니다. 애플리케이션 인증 정보는 프론트 환경변수(`VITE_*`)에 넣지 않습니다.

## 설치

신규 패키지는 사용자 승인 후 설치합니다. 이번 구현에 필요한 설치는 승인되었습니다.

```bash
cd /home/siem/siem-project
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
cd frontend
npm ci
```

## 더미 데이터 적재

PostgreSQL 서버를 실행하고 `.env`를 작성한 다음 프로젝트 루트에서 실행합니다.

```bash
.venv/bin/python database/import_dummy.py
```

기존 public 테이블이 하나라도 있으면 중단하며, 자동 삭제·초기화·덮어쓰기는 하지 않습니다. 덤프 전체를 하나의 트랜잭션으로 처리해 실패 시 롤백합니다. PostgreSQL 16의 최신 `psql` 클라이언트를 사용하세요. 덤프의 `\restrict`를 지원하는 버전이 필요합니다. 기존 테이블이 있으면 적재하지 말고 기존 데이터와 충돌 여부를 먼저 확인하세요.

## 실행

터미널 1 — 백엔드:

```bash
cd /home/siem/siem-project
.venv/bin/python backend/app.py
```

터미널 2 — 프론트:

```bash
cd /home/siem/siem-project/frontend
npm run dev -- --host 127.0.0.1
```

브라우저에서 **http://127.0.0.1:5173**에 접속합니다. 포트가 사용 중이면 Vite에 표시된 주소를 확인합니다. 프론트의 `/api` 요청은 Vite가 `127.0.0.1:5000`으로 프록시합니다. 백엔드 포트를 바꾸면 `frontend/vite.config.js`의 프록시도 변경해야 합니다. `npm run preview`는 빌드 확인용이며 개발용 API 프록시는 `npm run dev`에서 사용하세요.

더미 데이터 테스트 계정: `admin`, `analyst01`, `viewer01` / 비밀번호 `Siem!Test2026`. `olduser`는 비활성 계정이므로 로그인할 수 없습니다. `analyst03`의 과거 잠금은 실제 현재 시각 기준으로 자동 해제됩니다.

## 실행·종료 스크립트 (Ubuntu 개발·시연용)

루트의 `start.sh`는 Flask와 Vite를 백그라운드로 실행하고, `stop.sh`는 스크립트가 실행한 서버만 종료합니다. 어느 디렉터리에서든 스크립트의 절대 경로로 실행할 수 있습니다.

```bash
./start.sh
# http://127.0.0.1:5173/
./stop.sh
```

실행 전 다른 환경에도 Python 가상환경 `.venv` 및 `backend/requirements.txt` 의존성, Node.js 및 `frontend/node_modules`를 준비하고 `.env`의 DB 접속 설정을 작성해야 합니다. PostgreSQL이 실행 중이고 프로젝트 스키마가 준비되어 있어야 합니다. 가상환경·node_modules는 다른 OS에서 복사하지 말고 해당 환경에서 준비하세요. 스크립트는 패키지 설치, DB 생성·더미 적재·초기화, PostgreSQL 서비스 시작·종료를 수행하지 않습니다. 누락된 의존성이나 DB 연결 오류가 있으면 실행을 중단합니다. 기존 환경 준비 명령은 위 ‘설치’ 절을 참고하세요.

`./start.sh`는 기본적으로 `0.0.0.0`에서 실행하며 로컬 주소와 감지한 VM 네트워크 IPv4 주소를 함께 출력합니다. IP가 바뀌면 실행할 때 다시 감지합니다. 여러 네트워크 인터페이스가 있으면 주소를 모두 표시합니다. 같은 네트워크의 다른 PC에서 접속하려면:

```bash
./start.sh
# 다른 PC 브라우저: http://Ubuntu서버IP:5173/
```

다른 PC에서 해당 서버 포트로 통신할 수 있어야 합니다. SSH 접속만 가능한 환경에서는 기본 실행 후 PC에서 `ssh -N -L 15173:127.0.0.1:5173 siem@서버주소`를 유지하고 `http://127.0.0.1:15173/`로 접속하세요. Flask는 로컬에서만 대기하고 Vite가 API를 전달하므로 백엔드 포트를 외부에 열 필요는 없습니다.

로컬에서만 접속하려면 `./start.sh --host 127.0.0.1`을 사용하세요.

포트 지정 예시:

```bash
./start.sh --backend-port 15000 --frontend-port 15174
# http://127.0.0.1:15174/
```

백엔드 포트는 `--backend-port` → 환경변수/`.env`의 `BACKEND_PORT` → 5000 순으로 결정됩니다. 프론트 포트 기본값은 5173입니다. 두 포트는 달라야 합니다. 선택한 백엔드 포트는 Vite API 프록시에도 자동 적용합니다. 기존 터미널에서 직접 `npm run dev`를 실행할 때 프록시 기본값은 5000이며 다른 백엔드 포트를 쓰면 `SIEM_BACKEND_PORT=15000 npm run dev`처럼 지정하세요.

- 실행 전 의존성과 포트를 확인하고, Flask DB 상태 및 Vite API 프록시의 HTTP 200 응답을 기다립니다.
- 사용 중인 포트가 있으면 기존 프로세스를 종료하지 않고 중단합니다. 현재 다른 세션에서 수동 실행한 서버도 그대로 유지합니다.
- 실행 기록·로그는 Git 제외 경로 `.run/`에 저장합니다. 로그는 `tail -f .run/backend.log .run/frontend.log`로 확인합니다.
- PID·시작 시각·부팅 ID로 소유 프로세스를 확인한 뒤 프로세스 그룹을 종료합니다. PID가 재사용되면 해당 프로세스를 종료하지 않습니다. 종료 스크립트는 반복 실행할 수 있습니다.
- 부분 실행 실패 시 이번 실행에서 만든 프로세스만 정리합니다. DB 자체는 중지하거나 변경하지 않습니다.
- 코드 변경 후 Flask 반영이 필요하면 `./stop.sh` 후 `./start.sh`를 다시 실행합니다. 수동으로 실행한 서버는 해당 터미널에서 직접 관리하세요.
- Windows PowerShell용 실행 파일은 아닙니다. Ubuntu/WSL의 Bash에서 실행하는 개발·시연 스크립트입니다.

## 기능 및 테스트

- 로그인, bcrypt 검증, 실패 횟수, DB 정책 기반 계정 잠금·자동 해제
- HttpOnly 세션 쿠키, DB 토큰 해시, 세션 검사·미사용 자동 만료·로그아웃
- 현재 암호·복잡성·확인값 검증, bcrypt 비밀번호 변경, 전체 세션 회수·감사 이력
- 더미 DB 데이터 대시보드, 역할별 인증 이력·검색·필터, 반응형·테마 전환

대시보드는 더미 데이터 **전체 기간**을 조회합니다. 서비스 상태는 더미 데이터에 기록된 스냅샷이며 실시간 수집기 상태가 아닙니다. SIEM 전체 수집·탐지·경보 처리 기능을 구현했다고 의미하지 않습니다.

프로젝트 루트에서:

```bash
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v
```

`test_*.py`는 Python 표준 `unittest`로 실행합니다. 보안 함수·API 경계 테스트는 DB 없이 실행되고, 인증 통합 테스트는 실제 PostgreSQL의 임시 테이블에서 실행한 뒤 롤백합니다. public 데이터는 수정하지 않습니다. DB가 없거나 더미 스키마가 없으면 통합 테스트가 건너뛰어지므로 **skipped를 통과로 해석하지 마세요**.

프론트 검증:

```bash
cd frontend
npm run lint
npm run build
```

브라우저 검증(백엔드·Vite 실행 및 더미 적재 후):

```bash
cd /home/siem/siem-project
.venv/bin/python -m pip install playwright
PLAYWRIGHT_BROWSERS_PATH="$PWD/.playwright" .venv/bin/python -m playwright install chromium
.venv/bin/python backend/tests/browser_check.py
```

Ubuntu에서 Chromium 공유 라이브러리가 없으면 관리자 권한이 있는 세션에서 `sudo .venv/bin/python -m playwright install-deps chromium`을 먼저 실행하세요.

브라우저 검증은 실제 테스트 계정으로 로그인·접속 이력 조회·비밀번호 오류 검증·테마·모바일·로그아웃을 수행합니다. 비밀번호를 변경하지 않습니다. 로그인/로그아웃 이력은 DB에 남습니다. 계정 암호를 변경했다면 `E2E_LOGIN_ID`, `E2E_PASSWORD` 환경변수로 지정합니다. 결과와 스크린샷은 Git 제외된 `test-results/`에 저장합니다.

API 및 WBS 대응은 [구현 문서](backend/WBS_AUTH_IMPLEMENTATION.md)를 참고하세요.

현재 환경의 실행 결과와 미완료 항목은 [검증 기록](backend/VALIDATION.md)을 참고하세요.

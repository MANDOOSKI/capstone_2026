# 경보기 SIEM 기술 명세

개발자(팀원)를 위한 명세다. 기능정의서 2차(No 1–85)에서 구현이 끝난 영역을 장별로 정리한다. 입문자용 따라 하기 문서는 `siren_만들기.md`(별도)다.

> 기준: 실제 코드(브랜치별 최신). 설계 결정(Q 번호)과 코드가 다르면 코드를 기준으로 썼다.
> 경로는 `capstone/` 기준이다. 예: `backend/services/auth.py`
> 영역이 늘면 이 파일에 장을 추가한다(영역 4·5의 탐지·경보, 영역 8의 시스템 설정 등은 아직 장이 없다).

---

## 목차

- [0장 개요](#0장-개요)
  - 0.1 시스템 구성 / 0.2 영역과 장 / 0.3 설정 원칙 / 0.4 환경 준비와 DB 적용 / 0.5 실행 / 0.6 역할과 권한 / 0.7 공통 규칙
- [1장 로그인 및 인증 관리](#1장-로그인-및-인증-관리) (No 1–24)
  - 1.1 개요·No 매핑 / 1.2 구성 파일 / 1.3 API / 1.4 전역 가드 / 1.5 인증 흐름 / 1.6 테이블·기록 규칙 / 1.7 비밀번호 규칙 / 1.8 프론트 연동 / 1.9 계정 CLI / 1.10 설계 근거
- [2장 로그 수집 관리](#2장-로그-수집-관리) (No 25–54)
  - 2.1 개요·No 매핑 / 2.2 구성 파일 / 2.3 수집기 구조 / 2.4 API / 2.5 service_status 메시지 / 2.6 테이블·기록 규칙 / 2.8 운영 / 2.9 설계 근거
- [3장 로그 조회·파싱·정규화](#3장-로그-조회파싱정규화) (No 55–85)
  - 3.1 개요·No 매핑 / 3.2 구성 파일 / 3.3 파서 구조 / 3.4 규칙 적용 방식 / 3.5 이벤트 유형과 기본 규칙 / 3.6 시각 처리 / 3.7 실패와 재파싱 / 3.8 API / 3.9 SIEM 자체 기록 / 3.10 설계 근거 / 3.11 운영 / 3.12 검증 결과
- [부록 A 설정값 목록](#부록-a-설정값-목록) / [부록 B API 목록](#부록-b-api-목록) / [부록 C 알려진 한계](#부록-c-알려진-한계)

(2장에는 2.7이 없다. 설정값 목록을 부록 A로 모았기 때문이다.)

---

## 0장 개요

### 0.1 시스템 구성

```mermaid
flowchart LR
    BR["브라우저<br/>React 화면"] -- "/api/* (쿠키 세션)" --> WEB["웹 (Flask)<br/>:31345"]
    DEV["장비 · rsyslog"] -- "Syslog UDP·TCP" --> COL["수집기<br/>python -m collector"]
    EXT["외부 REST API"] -- "cron 주기 GET" --> COL
    WEB -- "업로드 접수, 자체 기록 사본(syslog)" --> DB[("PostgreSQL<br/>raw_log · normalized_event<br/>collect_job · parse_result ...")]
    COL -- "raw_log 저장, 업로드 적재" --> DB
    PAR["파서<br/>python -m parser"] -- "PENDING → 이벤트, 자체 이벤트(DB 감시)" --> DB
    DET["탐지 엔진<br/>(웹 프로세스 내부)"] -- "이벤트 → 위협 · 경보" --> DB
```

세 프로세스는 **DB로만** 만난다. 서로 직접 호출하지 않으므로 하나를 재시작해도 나머지가 계속 돈다.

| 프로세스 | 실행 | 하는 일 | 상태 표시 |
|---|---|---|---|
| 웹 | `python run.py` (또는 WSGI) | `/api/*`, React 정적 파일, 전역 인증 가드, 업로드 접수, 탐지 엔진 스레드 | `/api/health` |
| 수집기 | `python -m collector` | Syslog 수신, REST 수집, 업로드 적재 (2장) | `service_status` `COLLECTOR` |
| 파서 | `python -m parser` | `raw_log`(PENDING) → `normalized_event`, SIEM 자체 이벤트(DB 감시) (3장) | `service_status` `PARSER` |

데이터 흐름(한 줄): 장비 → (Syslog) 수집기 → `raw_log`(`parse_status=PENDING`) → 파서 → `normalized_event`(+ `parse_result`) → 탐지 → 위협 이벤트·경보. SIEM 자신의 로그인·관리자 작업은 `login_history`·`admin_audit_log`를 파서가 직접 읽어 `siren_*` 이벤트로 만든다(DB 감시, 3.9). 같은 내용이 로컬 syslog로도 사본이 나간다.

### 0.2 영역과 장

| 장 | 영역 | 기능정의서 No | 주요 테이블 |
|---|---|---|---|
| 1 | 로그인 및 인증 관리 | 1–24 | `admin_user`, `admin_session`, `login_history`, `admin_audit_log`, `system_setting` |
| 2 | 로그 수집 관리 | 25–54 | `collect_target`, `upload_file`, `collect_job`, `raw_log`, `service_status` |
| 3 | 로그 조회 및 파싱·정규화 | 55–85 | `parse_rule`, `parse_result`, `event_type`, `normalized_event` |

탐지·경보(영역 5)는 별도 문서 범위다. 이 명세에서는 이벤트를 읽는 쪽으로만 언급한다.

### 0.3 설정 원칙

| 종류 | 위치 | 예 |
|---|---|---|
| 관리자가 화면에서 바꿀 값 | `system_setting`(DB, TB_25) | 잠금 횟수, 세션 시간, 화면 갱신 주기, 수집·파싱 정책 |
| 설치 환경마다 다르거나 시작 때 한 번 정하는 값 | `.env` → `config.py` | DB 접속, 포트, Argon2 파라미터, 버퍼 크기 |
| 설정 대상이 아닌 것 | 코드 | 오류 문구, 스타일, HTTP 상태코드, 프로토콜 상수 |
| DDL 컬럼 길이 | 코드 상수 | `LOGIN_ID_MAX_LENGTH`(50), `USER_AGENT_MAX_LENGTH`(500), `AUDIT_SUMMARY_MAX_LENGTH`(500) |

- 환경변수 기본값은 `config.py` **한 곳**에만 있다. 다른 코드는 `config_value('KEY')`(`services/common.py`)로 읽는다.
- DDL 컬럼 길이 상수는 테이블 정의와 같아야 한다. 테스트가 DDL과 일치하는지 검증한다.
- `system_setting`은 `services/settings.get(conn, key)`로 읽고 `SETTINGS_CACHE_SEC`(기본 60)초 캐시한다. 값은 JSONB이며 코드에서 `int()` 등으로 변환한다. **웹·수집기·파서는 각자 캐시를 가지므로** 바꾼 값은 프로세스마다 최대 그 시간 뒤 반영된다. 이미 발급된 세션의 `expires_at`은 바뀌지 않고 다음 활동부터 새 값이 적용된다.
- 값 바꾸기: `UPDATE system_setting SET setting_value = '20', updated_at = now() WHERE setting_key = 'auth.lock_minutes';`
- 새 키를 추가할 때는 해당 SQL 파일(06, 07, 08)에 행을 넣고 다시 실행한다. 파일이 `ON CONFLICT DO NOTHING`이라 이미 있는 키의 값은 건드리지 않는다.
- `ui.*` 값은 화면이 `GET /api/auth/policy`로 받아 쓰므로 바꾼 뒤 **화면을 새로고침**해야 반영된다. `.env` 값은 모두 **프로세스 재시작**이 필요하다.
- 전체 키·변수 목록은 부록 A.

### 0.4 환경 준비와 DB 적용

#### 개발 환경

- 개발은 Ubuntu VM에서 한다. 백엔드는 `capstone/backend/.venv`(Python 3.10), 의존성은 `pip install -r requirements.txt`(개발용은 `requirements-dev.txt`, `pytest` 포함). 주요 의존성: Flask, psycopg 3, `argon2-cffi`, `croniter`, `python-dotenv`, `tzdata`.
- 프론트는 `capstone/frontend`에서 `npm install`, `npm run dev`(개발 서버 5173, `/api`를 백엔드로 프록시. 대상 주소는 `VITE_API_TARGET`), `npm run build`(`dist/`를 Flask가 `/`에서 서빙).
- `.env`는 git에 올리지 않는다. 예시와 설명은 `backend/.env.example`, `frontend/.env.example`.

#### SQL 파일과 적용

`backend/database/`의 파일은 번호 순서로 적용한다. 03은 번호를 비워 두었다.

| 번호 | 파일 | 내용 | 다시 실행 |
|---|---|---|---|
| 01 | `01_auth.sql` | TB_01~04: `admin_user`, `admin_session`, `login_history`, `admin_audit_log` | 불가(이미 있으면 오류) |
| 02 | `02_log_collect.sql` | `log_type`, `collect_target`, `upload_file`, `collect_job`, `raw_log`, `service_status` 등 | 불가 |
| 04 | `04_detect_prereq.sql` | `event_type`, `normalized_event` 등 탐지 선행 테이블 | 불가 |
| 05 | `05_detect_alert.sql` | 탐지 규칙·위협 이벤트·경보 | 불가 |
| 06 | `06_system_setting.sql` | `system_setting`과 초기값(인증·UI·수집 기본 포트·보관·탐지) | 가능 |
| 07 | `07_collect.sql` | 수집 인덱스, DEFAULT 파티션, `ensure_partitions()`, 수집 설정 | 가능 |
| 08 | `08_parse.sql` | `parse_rule`, `parse_result`, 이벤트 유형, 기본 규칙, 파싱 설정, `ensure_partitions()` 확장 | 가능 |
| 99 | `99_grants.sql` | 앱 롤(`siren_app`) 권한. `admin_audit_log`와 `login_history`는 INSERT·SELECT만 | 가능 |

```
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh siren_db 06 07 08 99     # 지정한 파일만
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh --test                     # 테스트 DB 재생성 후 01 02 04 05 06 07 08 99 전체 적용
```

- **`sudo -u postgres`로 접속해 `SET ROLE <소유자>`로 실행한다.** DB 롤 비밀번호는 묻지 않고 sudo 비밀번호만 묻는다. `postgres` 계정이 홈 디렉터리를 읽을 수 없어 SQL은 표준 입력으로 넘기고 `psql`은 `/tmp`에서 실행한다.
- 하나라도 실패하면 `--single-transaction`으로 전체 롤백.
- 롤·DB 이름은 **환경변수 > `backend/.env` > 기본값** 순서: `DB_USER`(앱 롤, 필수), `DB_OWNER`(소유자 롤, 기본 `siren_db`), `DB_TEST_NAME`(`--test`가 만드는 DB, 기본 `siren_test`). 식별자 형식(영문·숫자·밑줄)만 허용한다.
- `99_grants.sql`은 psql 변수 `app_role`을 받는다. `init_db.sh`가 `DB_USER`를 `-v app_role=...`로 넘긴다. 직접 실행할 때는 변수를 줘야 한다.
- 새 테이블이나 파티션을 만든 뒤에는 99를 다시 실행한다.
- **`ensure_partitions(n)`**: 이번 달부터 n개월 뒤까지 `raw_log`·`normalized_event`·`parse_result`의 월 파티션을 만들고 DEFAULT에 쌓인 해당 월 행을 새 파티션으로 옮긴다. 소유자 롤로 실행하며 PUBLIC의 실행 권한은 회수했고 `search_path`를 고정했다. 정의가 07(2개 테이블)과 08(3개 테이블)에 있으므로 **07 뒤에는 08도 함께** 실행한다. 정기 실행 타이머는 설치 단계에서 붙인다.
- 파티션 경계는 UTC, 화면 날짜·수집 구간·통계 날짜는 KST다.

### 0.5 실행

```
(.venv) user@vm:~/바탕화면/capstone/backend$ python run.py                 # 웹
(.venv) user@vm:~/바탕화면/capstone/backend$ python -m collector           # 수집기 (별도 터미널)
(.venv) user@vm:~/바탕화면/capstone/backend$ python -m parser              # 파서 (별도 터미널)
(.venv) user@vm:~/바탕화면/capstone/backend$ flask --app run create-admin admin --name 관리자 --role ADMIN   # 첫 계정(1.9)
```

- 순서는 상관없다. 수집기가 꺼져 있으면 로그가 안 들어오고, 파서가 꺼져 있으면 `raw_log`가 `PENDING`으로 쌓였다가 켜면 따라잡는다.
- 웹의 디버거는 `FLASK_DEBUG=1`일 때만 켜진다(운영에서는 반드시 0). 개발용 API(`/api/dev/*`)는 `APP_PROFILE=dev`일 때만 등록되고 ADMIN만 쓸 수 있다.
- 운영의 서비스화(systemd 유닛, 포트 514)는 2.8.3. 설치 스크립트(`install.sh`)가 계정 생성·유닛 등록·파티션 타이머를 묶을 예정이다.
- **pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행한다**(3.11). 테스트 DB는 `./init_db.sh --test`.

### 0.6 역할과 권한

| 기능 | ADMIN | ANALYST | VIEWER |
|---|---|---|---|
| 로그인, 비밀번호 변경, 로그아웃 | O | O | O |
| 수집 대상 등록·수정·삭제 | O | X | X |
| 로그 파일 업로드 | O | O | X |
| 수집 상태·통계·오류·이력 조회 | O | O | O |
| 원본·이벤트·파싱 결과 조회 | O | O | O |
| 파싱 실패 재파싱 | O | O | X |
| 원문·`normalized_json`·원문 검색(`q`)·사용자 검색(`user`)·규칙 정규식 | O | O | X (마스킹, 3.8.1) |
| 탐지 규칙 변경, 경보 처리(영역 5) | O | O | X |
| `/api/dev/*` (개발 프로필) | O | X | X |

- 가드는 `/api/*` 전체에 로그인을 요구한다(1.4). 역할 제한은 각 라우트가 `require_writable`(VIEWER 차단) 또는 `require_admin`(ADMIN만)을 호출해 건다. 둘 다 사용자를 알 수 없으면 401로 거부한다(fail-closed).
- 화면은 역할에 따라 버튼과 폼을 숨기지만 편의일 뿐이고 **서버가 최종 검사**한다.

### 0.7 공통 규칙

- **오류 응답**은 `{"error": "문장"}` 형식이다. `register_error_handlers`를 쓰는 Blueprint(`auth`, `collect`, `collect_target`, `logs`, `alert`, `detection_rule`, `threat_event`, `code`, 개발용 `dev_detect`)는 예외·HTTP 오류(413 등)도 이 JSON으로 나간다. `ApiError`는 처리하면서 롤백한다.
- **시각**은 UTC ISO-8601(`2026-11-10T07:41:43.123Z`)이다. 상세 조회 키가 되는 시각은 마이크로초까지(3.8). 날짜 조건(`YYYY-MM-DD`)은 KST 날짜이고 종료일 당일을 포함한다.
- **목록 응답**은 `{content, total, page, size, ...}`, `page`는 0부터, `size`는 최대 200.
- **요청 형식**: 변경 요청(POST/PUT/PATCH)은 `Content-Type: application/json`(없으면 415). 예외는 업로드 한 경로(multipart, Origin 필수). 본문은 `MAX_REQUEST_BYTES`(64KiB)까지, 업로드는 `UPLOAD_MAX_BYTES`(50MB)까지.
- **감사 로그**(`admin_audit_log`): 설정·업무 변경은 `audit()`로 같은 트랜잭션에서 기록한다(롤백되면 같이 사라짐). `audit()`는 동시에 SIEM 자체 기록 사본(`admin_action`, syslog)도 예약한다. `siren_admin_action` 이벤트는 파서가 DB(`admin_audit_log`)에서 만든다(3.9).
- **상태 표시**: 수집기·파서는 `service_status`에 10초마다 heartbeat를 남기고, 화면은 마지막 신호가 30초 이내인지(`alive`)로 정상/중지를 판단한다. 비정상 종료도 신호의 나이로 알 수 있다.

---

## 1장 로그인 및 인증 관리

기능정의서 2차 No 1–24. ID/PW 로그인, 로그인 실패 잠금, 서버 측 세션(쿠키), 로그아웃, 유휴·절대 만료, 비밀번호 변경·정책, 그리고 `/api/*` 전체를 로그인 필수로 막는 전역 가드를 제공한다.

### 1.1 개요와 기능정의서 매핑

ID/PW 로그인, 로그인 실패 잠금, 서버 측 세션(쿠키), 로그아웃, 유휴·절대 만료, 비밀번호 변경·정책을 제공한다. `/api/*` 전체를 로그인 필수로 막는 전역 가드도 이 영역이 가진다.

| 기능정의서 No | 기능 | 구현 위치 |
|---|---|---|
| 1–3 | 인증 관리 / 로그인 / 관리자 인증 | `routes/auth.py`, `services/auth.login` |
| 4 | ID/PW 로그인, 실패 시 원인 비노출 | `POST /api/auth/login`, `GENERIC_FAIL`, `LoginPage.jsx` |
| 5 | 비밀번호 해시 검증, 평문 저장·로그 금지 | `verify_password` (Argon2id), 로그·감사에 비밀번호 미기록 |
| 6–7 | 실패 횟수 기록(계정·시각·IP), 성공 시 초기화 | `admin_user.failed_login_count`, `login_history` |
| 8 | 5회 실패 시 15분 제한, 자동 해제, 이력 기록 | `_login_failed`, `locked_until`, 감사 `LOCK` |
| 9–11 | 로그아웃, 서버 측 세션 무효화 | `POST /api/auth/logout`, `revoke_token` |
| 12–14 | 세션 발급, 요청마다 유효성 검증, 무효 시 로그인 화면 | `create_session`, `authenticate`, `guard` |
| 15–16 | 유휴 시간 후 자동 로그아웃, 안내 후 이동 | `expires_at` 슬라이딩, `App.jsx` 카운트다운 |
| 17–19 | 비밀번호 복잡성(길이, 영문·숫자·특수문자) | `password_problems`, `PasswordPage.jsx` 체크리스트 |
| 20–22 | 기존 비밀번호 확인 후 변경, 변경 이력 | `POST /api/auth/password`, 감사 `PASSWORD_CHANGE` |
| 23–24 | Argon2id 해시(솔트 포함), SHA-256 단독·평문 금지 | `argon2-cffi` `PasswordHasher` |

명세 외 추가: 절대 만료(`auth.session_absolute_hours`), `X-Background` 활동 제외, 비밀번호 변경 시 다른 세션 종료, 계정 생성 CLI, 보안 점검 후 강화(동시 처리 상한 429, 가짜 잠금, 로그인 ID별 직렬화, 요청 본문 64KiB 제한, 보안 헤더).

### 1.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `services/auth.py` | 핵심 로직. 해시, 정책 검사, 세션, 로그인, 잠금, 비밀번호 변경, 계정 생성·해제 |
| `services/settings.py` | `system_setting` 읽기, `SETTINGS_CACHE_SEC`초 캐시 (`get`, `clear_cache`) |
| `routes/auth.py` | Blueprint `/api/auth`, 전역 가드 `guard`, 쿠키 처리, CLI 등록 |
| `services/common.py` | `current_user(conn)`, `current_user_id(conn)`, `audit(...)`, `require_writable(conn)`(사용자가 없으면 401, VIEWER면 403 - fail-closed). `g.auth_user`가 있으면 그 값을 쓴다 |
| `routes/collect_target.py`, `alert.py`, `detection_rule.py` | 변경 API에서 `require_writable` 호출 (VIEWER 차단). 수집 대상 3곳, 경보 2곳, 탐지 규칙 4곳 |
| `run.py` | `auth_bp` 등록, `register_cli(app)` 호출 |
| `config.py` | `SESSION_TOKEN_COOKIE`, `SESSION_COOKIE_SECURE`, `AUTH_MAX_CONCURRENT`, `MAX_CONTENT_LENGTH`(64KiB), `APP_PROFILE`(기본 `prod`) |
| `database/01_auth.sql` | TB_01 `admin_user`, TB_02 `admin_session`, TB_03 `login_history`, TB_04 `admin_audit_log` |
| `database/06_system_setting.sql` | TB_25 `system_setting` + 초기값 (03 번호는 파싱 영역 몫으로 비움) |
| `database/99_grants.sql` | `siren_app` 권한. `admin_audit_log`, `login_history`는 UPDATE/DELETE 회수(INSERT·SELECT만). 여러 번 실행해도 안전 |
| `database/init_db.sh` | SQL 파일 적용 스크립트 (`sudo -u postgres` + `SET ROLE siren_db`) |
| `requirements.txt`, `requirements-dev.txt` | `argon2-cffi>=23.1` 추가, dev는 `pytest>=8` |

#### 프론트 (`frontend/src/`)

| 파일 | 역할 |
|---|---|
| `api.js` | 공통 `api()` 래퍼. `X-Background`, 401 처리, `takeSession`/`setSession` |
| `App.jsx` | 사용자 표시, 세션 만료 카운트다운, 로그아웃(실패 시 안내만 띄우고 이동하지 않음), `#password` 메뉴 |
| `pages/LoginPage.jsx` | 로그인 폼, 안내 메시지(만료·로그아웃), 정책 문구 |
| `pages/PasswordPage.jsx` | 비밀번호 변경 폼, 입력 중 규칙 체크리스트 |

### 1.3 API 명세

공통 규칙:

- 요청 본문은 64KiB까지(`MAX_CONTENT_LENGTH`). 넘으면 413.
- 응답은 JSON. 오류는 `{"error": "문장"}` 형식이다. 변경 요청(POST/PUT/PATCH)은 `Content-Type: application/json` 필수.
- 인증은 쿠키(기본 이름 `session_token`)로 한다. 쿠키 속성은 `HttpOnly; SameSite=Strict; Path=/`, `Secure`는 `SESSION_COOKIE_SECURE=1`일 때만.
- 시각은 UTC ISO-8601, 밀리초, `Z` 접미사 (예: `2026-11-10T07:41:43.123Z`).

| 메서드 | 경로 | 로그인 필요 | 용도 |
|---|---|---|---|
| GET | `/api/health` | 아니오 | 서버·DB 연결 확인 (기존, 가드 예외) |
| GET | `/api/auth/policy` | 아니오 | 로그인 화면·비밀번호 화면 안내용 정책 값 |
| POST | `/api/auth/login` | 아니오 | 로그인 |
| POST | `/api/auth/logout` | 아니오 | 로그아웃 (이미 끊긴 세션이어도 200) |
| GET | `/api/auth/me` | 예 | 현재 사용자·만료 시각·서버 시각 |
| POST | `/api/auth/password` | 예 | 비밀번호 변경 |

#### 1.3.1 GET /api/auth/policy

응답 200:

```json
{
  "session_idle_min": 30,
  "session_absolute_hours": 12,
  "lock_fail_count": 5,
  "lock_minutes": 15,
  "password_min_length": 10,
  "password_max_length": 128,
  "ui_session_refresh_sec": 60,
  "ui_alert_poll_sec": 30,
  "ui_notice_redirect_ms": 1500
}
```

`password_max_length`는 `auth.password_max_length`, `ui_*` 세 값은 `ui.*` 키에서 온다(부록 A).

#### 1.3.2 POST /api/auth/login

요청:

```json
{ "login_id": "admin", "password": "Secret!2345" }
```

성공 200. 응답 본문은 `/me`와 같고, `Set-Cookie`로 새 토큰을 내려준다.

```json
{
  "user_id": 1, "login_id": "admin", "display_name": "관리자", "role": "ADMIN",
  "expires_at": "2026-11-10T08:11:43.123Z", "server_time": "2026-11-10T07:41:43.130Z"
}
```

| 상태 | 의미 | 본문 |
|---|---|---|
| 200 | 로그인 성공 | 위 본문 + 쿠키 |
| 401 | 아이디 없음, 비활성 계정, 비밀번호 불일치 (구분 없이 동일 문구) | `{"error": "아이디 또는 비밀번호가 올바르지 않습니다."}` |
| 403 | `Origin` 헤더가 요청 호스트와 다름 | `{"error": "허용되지 않은 요청 출처입니다."}` |
| 413 | 본문이 64KiB 초과 | `{"error": ...}` (처리기가 변환) |
| 415 | JSON이 아닌 요청 | `{"error": "JSON 형식으로 요청하세요."}` |
| 429 | 로그인·비밀번호 변경 동시 처리 상한(`AUTH_MAX_CONCURRENT`, 기본 4) 초과. DB 작업 없이 즉시 응답 | `{"error": "요청이 많습니다. 잠시 후 다시 시도하세요."}` |
| 423 | 계정 잠금 중, 또는 이번 실패로 잠금 발생 | `{"error": "로그인이 제한되었습니다. 15분 후 다시 시도하세요.", "locked_until": "..."}` |

- 남은 시도 횟수는 응답에 넣지 않는다. 화면은 `policy`의 `lock_fail_count`, `lock_minutes`로 일반 안내만 보여 준다.
- 요청에 기존 세션 쿠키가 있으면 그 세션은 폐기된다(세션 고정 방지).
- 잠금 남은 분은 올림(`ceil`), 최소 1분.
- **없는 ID·비활성 계정에도 같은 잠금 규칙을 흉내 낸다(가짜 잠금).** 같은 ID로 5회 실패하면 실제 계정처럼 423이 나온다. 그래서 423 여부로 계정 존재를 알 수 없다. 가짜 잠금에는 `LOCK` 감사 기록이 없다.
- `login_id`/`password`가 문자열이 아니면 빈 문자열로 취급해 401이 된다. 비밀번호는 항상 앞 `auth.password_max_length`(128)자만 잘라 해시 검증하고(응답 시간 일정), 원래 길이가 그보다 길면 검증 결과와 무관하게 실패 처리한다.
- **형식 오류는 400**이다: `login_id` 또는 `password`에 NUL 문자(`\x00`)가 있거나 `login_id`가 50자(`LOGIN_ID_MAX_LENGTH`)를 넘으면 `{"error": "입력값을 확인하세요."}`. DB 작업과 `login_history` 기록 없이 거절한다.

#### 1.3.3 POST /api/auth/logout

본문은 `{}`면 된다. 쿠키가 없거나 이미 만료된 세션이어도 200이다.

```json
{ "message": "로그아웃되었습니다." }
```

응답에서 쿠키를 삭제한다. 유효한 세션이었다면 서버에서 `revoked_at`을 채우고 `login_history`에 `LOGOUT`을 남긴다.

#### 1.3.4 GET /api/auth/me

로그인 필요. 응답 200은 1.3.2 성공 본문과 같다. 클라이언트는 `server_time - 로컬 시각`으로 시계 차이를 보정해 `expires_at`까지 남은 시간을 계산한다. `X-Background: 1`을 붙이면 세션 연장 없이 현재 만료 시각만 돌려준다.

| 상태 | 의미 |
|---|---|
| 200 | 유효한 세션 |
| 401 | 쿠키 없음, 만료, 폐기됨 → `{"error": "로그인이 필요합니다."}` |

#### 1.3.5 POST /api/auth/password

요청:

```json
{ "current_password": "Old!pass123", "new_password": "New!pass4567", "new_password_confirm": "New!pass4567" }
```

성공 200: `{"message": "비밀번호가 변경되었습니다."}` + 새 세션 쿠키.

| 상태 | 의미 | 본문 |
|---|---|---|
| 200 | 변경 성공 | 위 메시지 |
| 400 | 현재 비밀번호 불일치(횟수 미달) | `{"error": "현재 비밀번호가 올바르지 않습니다."}` |
| 400 | 새 비밀번호 확인 불일치 | `{"error": "새 비밀번호 확인이 일치하지 않습니다."}` |
| 400 | 정책 위반 | `{"error": "10자 이상이어야 합니다. 숫자를 포함해야 합니다.", "problems": ["10자 이상이어야 합니다.", "숫자를 포함해야 합니다."]}` |
| 401 | 세션 없음/만료, 또는 현재 비밀번호를 기준 횟수만큼 틀려 세션 종료 | `{"error": "현재 비밀번호를 5회 잘못 입력해 로그아웃되었습니다."}` (쿠키 삭제) |
| 403, 413, 415, 429 | Origin 불일치, 본문 초과, JSON 아님, 동시 처리 상한 | 공통 |

검사 순서: 현재 비밀번호 확인 → 확인 입력 일치 → 정책 검사. 정책 위반 사유(`problems`)는 한 번에 모두 돌려준다.

성공 시 처리: 새 해시 저장 → 본인의 모든 세션 폐기 → 현재 브라우저용 새 세션 발급(절대 만료 기준 시각은 기존 로그인 시각 유지) → 감사 로그 `PASSWORD_CHANGE`.

#### 1.3.6 상태코드 요약

| 코드 | 이 영역에서의 의미 |
|---|---|
| 200 | 성공 |
| 400 | 비밀번호 변경 입력 오류 (`problems` 포함 가능) |
| 401 | 로그인 필요/세션 무효, 로그인 자격 증명 오류, 비밀번호 변경 중 세션 종료 |
| 403 | Origin 불일치, `/api/dev/*`에 ADMIN이 아닌 사용자, VIEWER의 변경 시도(`require_writable`) |
| 413 | 요청 본문 64KiB 초과 |
| 415 | 변경 요청이 JSON이 아님 (DELETE는 제외) |
| 429 | 로그인·비밀번호 변경의 동시 처리 상한 초과 (자원 고갈 방지) |
| 423 | 로그인 제한(잠금) 중. 실제 계정이 아닌 ID의 가짜 잠금 포함 |

### 1.4 전역 가드 규칙

`routes/auth.py`의 `guard()`가 `@bp.before_app_request`로 모든 요청 앞에서 실행된다. `/api/`로 시작하지 않는 경로(React 정적 파일)는 건드리지 않는다.

순서대로:

1. **Origin 검사** (POST/PUT/PATCH/DELETE): `Origin` 헤더가 있으면 `urlsplit(origin).netloc == request.host`여야 한다. 아니면 403. 헤더가 없으면 통과(curl, 같은 출처 일부 요청).
2. **JSON 강제** (POST/PUT/PATCH): `request.mimetype != 'application/json'`이면 415. DELETE는 본문이 없으므로 제외.
3. **공개 목록** `PUBLIC`에 `(메서드, 경로)`가 정확히 있으면 인증 없이 통과 (`g.auth_user = None`):
   - `GET /api/health`
   - `GET /api/auth/policy`
   - `POST /api/auth/login`
   - `POST /api/auth/logout`
4. **세션 검증**: `auth.authenticate(...)`. 실패하면 401 `{"error": "로그인이 필요합니다."}`. 쿠키가 있었다면 응답에서 삭제한다.
5. 성공하면 `g.auth_user = user`. 이후 `services.common.current_user(conn)`이 이 값을 돌려주므로, 기존 라우트가 쓰는 `current_user_id()`가 자동으로 작업자를 기록한다.
6. `/api/dev/*`는 `role == 'ADMIN'`만. 아니면 403.

7. 응답 후처리(`after_app_request`): 모든 응답에 `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.

`register_error_handlers`가 붙은 Blueprint(`auth`, `alert`, `detection_rule`, `threat_event`, `code`, `collect_target`, `dev_detect`)는 예외·HTTP 오류(413 등)도 `{"error": ...}` JSON으로 응답한다.

**CSRF 방어의 전제**: SameSite=Strict + JSON 강제 + Origin 검사에 기댄다. 교차 출처 CORS 허용(flask-cors 등)을 추가하면 이 방어가 무너지므로, 추가하려면 CSRF 토큰을 먼저 도입해야 한다(가드 위 주석에도 명시).

화이트리스트 방식이라 새 API를 만들면 자동으로 로그인 필수가 된다. 공개해야 하면 `PUBLIC`에 추가해야 한다.

주의:

- 1·2번이 3·4번보다 먼저다. 그래서 로그인하지 않고 JSON이 아닌 POST를 보내면 401이 아니라 415를 받는다.
- 역할(`role`) 제한은 `/api/dev/*`만 가드가 처리한다. VIEWER의 쓰기 제한은 각 라우트가 `require_writable(conn)`을 호출해야 적용된다. 현재 호출하는 라우트: `routes/collect_target.py`(등록·수정·삭제 3곳), `routes/alert.py`(경보 상태 변경, 오탐 지정 2곳), `routes/detection_rule.py`(규칙 등록·수정·삭제·활성화 4곳). 새 변경 API를 만들면 직접 호출해야 한다.
- `require_writable`은 fail-closed다. 사용자를 알 수 없으면(None) 통과시키지 않고 401을 낸다.
- 로그인·비밀번호 변경 라우트는 `_hash_limited` 데코레이터가 프로세스 전역 `BoundedSemaphore`(`AUTH_MAX_CONCURRENT`)로 동시 실행을 제한한다. 자리가 없으면 DB를 건드리지 않고 429.
- `X-Background: 1` 요청은 유효성만 보고 `last_activity_at`·`expires_at`을 갱신하지 않는다.

### 1.5 인증 흐름

#### 1.5.1 로그인

```mermaid
sequenceDiagram
    participant B as 브라우저
    participant G as guard (before_app_request)
    participant S as services/auth.login
    participant D as PostgreSQL

    B->>G: POST /api/auth/login {login_id, password}
    G->>G: Origin 검사, JSON 검사, PUBLIC 통과
    G->>G: 동시 처리 상한 확인 (초과 시 429)
    G->>S: login(...)
    S->>D: pg_advisory_xact_lock(login_id) (같은 ID 직렬화)
    S->>D: SELECT admin_user ... FOR UPDATE
    alt 없는 ID 또는 비활성
        S->>S: 더미 해시 검증 (시간 맞추기), 가짜 잠금(_ghost) 확인
        S->>D: login_history FAIL (NO_USER / INACTIVE) 또는 LOCKED
        S-->>B: 401 일반 문구 (가짜 잠금 중이면 423)
    else 잠금 중 (locked_until > now)
        S->>S: 더미 해시 검증
        S->>D: login_history LOCKED
        S-->>B: 423 + locked_until (연장 안 함)
    else 비밀번호 불일치
        S->>D: login_history FAIL (BAD_PASSWORD), 실패 횟수 +1
        alt 횟수 >= 5
            S->>D: locked_until = now + 15분, 횟수 0, 감사 LOCK
            S-->>B: 423
        else
            S-->>B: 401 일반 문구
        end
    else 성공
        S->>D: 실패 횟수 0, locked_until NULL, last_login_at, (필요 시 재해시)
        S->>D: 이전 세션 폐기, 새 세션 INSERT (토큰 SHA-256만 저장)
        S->>D: login_history SUCCESS
        S-->>B: 200 + Set-Cookie (HttpOnly, SameSite=Strict)
    end
    Note over G,D: 라우트가 정상 반환하면 teardown에서 COMMIT. 실패 응답도 예외가 아니므로 실패 기록이 커밋된다
```

#### 1.5.2 요청 검증·만료·로그아웃·비밀번호 변경

```mermaid
flowchart TD
    R["요청 /api/* (공개 목록 제외)"] --> C{"쿠키 토큰 있음?"}
    C -- 없음 --> U401["401 로그인이 필요합니다"]
    C -- 있음 --> Q["token_hash로 admin_session 조회 (revoked_at IS NULL)"]
    Q --> F{"행 있음?"}
    F -- 없음 --> U401
    F -- 있음 --> E{"expires_at <= now 또는 로그인+12시간 <= now 또는 계정 비활성?"}
    E -- 예 --> V["revoked_at 기록 (먼저 갱신한 요청 1건만)"]
    V --> X["만료였으면 login_history EXPIRED 기록"]
    X --> U401
    E -- 아니오 --> BG{"X-Background: 1 ?"}
    BG -- 예 --> OK["g.auth_user 설정, 만료 시각 그대로"]
    BG -- 아니오 --> SL["last_activity_at = now, expires_at = least(now+30분, 로그인+12시간)"]
    SL --> OK
    OK --> ROUTE["라우트 실행"]
```

- **로그아웃**: 토큰이 가리키는 세션에 `revoked_at`을 채우고 `LOGOUT` 기록. 이후 같은 쿠키는 401.
- **절대 만료 판정**: `expires_at`과 별개로 `created_at + absolute <= now()`도 매 요청에서 직접 검사한다(첫 요청부터 적용). 폐기할 때 `expires_at`을 절대 만료 시각 이하로 맞춰 실제 만료 시각이 남게 한다.
- **만료 감지**: 서버에 타이머가 없다. 만료된 세션은 그 토큰이 다음 요청에 쓰일 때 폐기하고 `EXPIRED`를 남긴다(부록 C.1 참고). 화면은 카운트다운이 0이 되면 스스로 로그인 화면으로 간다.
- **비밀번호 변경**:
  1. `admin_user`를 `FOR UPDATE`로 잠그고 현재 비밀번호 검증 (입력은 앞 128자로 잘라 항상 검증)
  2. 틀리면 세션별 카운터 +1. 기준 횟수(`auth.lock_fail_count`)에 닿으면 그 세션을 폐기하고 `login_history`에 `LOGOUT`/`PASSWORD_CHECK_FAILED`, 401 반환
  3. 맞으면 확인 입력·정책 검사 후 해시 저장, 본인의 **모든** 세션 폐기, 새 세션 발급, 감사 기록

### 1.6 사용 테이블과 기록 규칙

DDL 전체는 `database/01_auth.sql`, `06_system_setting.sql`에 있다. 여기서는 이 영역이 쓰는 컬럼만 적는다.

#### 1.6.1 admin_user (TB_01)

| 컬럼 | 쓰임 |
|---|---|
| `login_id` | 로그인 ID. UNIQUE. 대소문자 구분 (비교는 `=`) |
| `password_hash` | Argon2id 인코딩 문자열(솔트·파라미터 포함). 평문 저장 안 함 |
| `role` | `ADMIN` / `ANALYST` / `VIEWER` |
| `failed_login_count` | 연속 실패 횟수. 성공 시, 잠금 발생 시 0 |
| `locked_until` | 잠금 해제 시각. NULL 또는 과거면 제한 없음. 경과하면 자동 해제 |
| `password_changed_at` | 비밀번호 변경 시각 |
| `last_login_at` | 마지막 로그인 성공 시각 |
| `is_active` | FALSE면 로그인 불가, 기존 세션은 다음 요청에서 폐기 |
| `mfa_secret_enc` | 사용하지 않음(이번 범위 밖) |

#### 1.6.2 admin_session (TB_02)

| 컬럼 | 쓰임 |
|---|---|
| `token_hash` | 쿠키 토큰(`secrets.token_urlsafe(32)`)의 SHA-256 hex. 원문은 저장 안 함 |
| `client_ip`, `user_agent` | 로그인 시점 값 (`user_agent`는 500자 절단) |
| `created_at` | 로그인 시각. 절대 만료의 기준. 비밀번호 변경으로 세션이 재발급돼도 이 값을 이어 간다 |
| `last_activity_at` | 마지막 활동. `X-Background` 요청은 갱신 안 함 |
| `expires_at` | `least(활동 시각 + idle분, created_at + absolute시간)` |
| `revoked_at` | 로그아웃·만료 감지·비밀번호 변경·계정 비활성 시 기록 |

#### 1.6.3 login_history (TB_03)

| result | fail_reason | 언제 |
|---|---|---|
| `SUCCESS` | NULL | 로그인 성공 |
| `FAIL` | `NO_USER` | 없는 ID (`user_id`는 NULL) |
| `FAIL` | `INACTIVE` | 비활성 계정 |
| `LOCKED` | `NO_USER` / `INACTIVE` | 없는 ID·비활성 계정의 **가짜 잠금** 중 시도 (`user_id`는 NULL 또는 비활성 계정 번호) |
| `FAIL` | `BAD_PASSWORD` | 비밀번호 불일치 (5번째 실패도 `FAIL`로 남고, 별도로 감사 `LOCK`) |
| `LOCKED` | `LOCKED` | 잠금 중 로그인 시도 |
| `LOGOUT` | NULL | 로그아웃 |
| `LOGOUT` | `PASSWORD_CHECK_FAILED` | 비밀번호 변경 화면에서 현재 비밀번호를 기준 횟수 틀려 세션 종료 |
| `EXPIRED` | NULL | 만료된 세션이 다음 요청에서 감지될 때 |

`input_login_id`는 입력한 ID 원문(50자 절단), `client_ip`는 `request.remote_addr`다. 비밀번호는 어디에도 기록하지 않는다.

#### 1.6.4 admin_audit_log (TB_04, INSERT 전용)

| action | menu | 언제 | `user_id` | 비고 |
|---|---|---|---|---|
| `LOCK` | `인증 관리` | 연속 실패로 잠금 발생 | NULL (시스템 자동) | `target_table=admin_user`, `after_value`={locked_until, failed_count} |
| `PASSWORD_CHANGE` | `인증 관리` | 비밀번호 변경 성공 | 변경한 본인 | `before_value`/`after_value`는 NULL. 해시를 넣지 않음 |
| `CREATE` | `인증 관리` | CLI `create-admin` | NULL (CLI는 요청 밖) | `after_value`={login_id, role}. `client_ip`도 NULL |
| `UNLOCK` | `인증 관리` | CLI `unlock-admin` | NULL | `target_id`=해제된 계정 번호 |

`siren_app`은 `login_history`에도 UPDATE/DELETE 권한이 없다(`99_grants.sql`). 이력은 INSERT·SELECT만 가능하다.

`audit()`는 호출한 트랜잭션 안에서 기록되므로, 이후 단계에서 예외가 나 롤백되면 같이 사라진다.

#### 1.6.5 system_setting (TB_25)

`setting_key`(PK), `setting_value`(JSONB), `description`, `updated_by`, `updated_at`. 부록 A 참고.

### 1.7 비밀번호 규칙

`password_problems`가 검사하는 규칙이다. 최소 길이와 최대 길이는 `system_setting`(부록 A)의 값이다.


| 규칙 | 사유 문구 |
|---|---|
| 길이 < 최소 | `N자 이상이어야 합니다.` |
| 길이 > 128 | `128자 이하여야 합니다.` |
| 영문(A–Z, a–z) 없음 | `영문을 포함해야 합니다.` |
| 숫자 없음 | `숫자를 포함해야 합니다.` |
| 특수문자 없음 (`string.punctuation` 32자) | `특수문자를 포함해야 합니다.` |
| 아이디 포함 (대소문자 무시) | `아이디를 포함할 수 없습니다.` |
| 현재 비밀번호와 동일 (변경 시) | `현재 비밀번호와 달라야 합니다.` |

### 1.8 프론트 연동 규칙

#### 1.8.1 api.js 래퍼

모든 화면은 `fetch`를 직접 쓰지 않고 `api(path, { method, body, background })`를 쓴다. 경로는 `/api` 뒤부터 쓴다 (예: `api('/auth/me')`).

- `Content-Type: application/json`을 항상 붙인다. POST/PUT/PATCH에 `body`가 없으면 `{}`를 보낸다(없으면 서버가 415).
- `background: true`면 `X-Background: 1`을 붙인다. **사용자가 한 행동이 아닌 자동 호출**(폴링)에 쓴다. 지금 쓰는 곳: `/health`, `/auth/me`, `/auth/policy`, `/alerts/summary`.
- 오류는 `Error`를 던진다. `err.status`(HTTP 코드), `err.problems`(비밀번호 사유 배열)가 붙는다.

#### 1.8.2 401 처리

로그인 요청(`/auth/login`)이 아닌 호출이 401을 받으면 `api()`가 직접 처리한다.

1. 현재 해시(`location.hash`)가 있고 `login`이 아니면 `sessionStorage.returnTo`에 저장
2. 서버가 준 `error` 문구를 `sessionStorage.loginMessage`에 저장
3. `location.hash = 'login'`으로 이동

그 뒤 같은 `Error`를 던지므로 호출한 화면의 `catch`도 실행된다.

#### 1.8.3 returnTo와 안내 메시지

- `LoginPage`는 마운트 때 `takeSession('loginMessage')`로 안내 문구(만료·로그아웃)를 읽어 보여 주고 지운다.
- 로그인 성공 시 `takeSession('returnTo') || 'dashboard'`로 이동한다. `returnTo`는 해시 조각(예: `alerts`)이다.
- 값을 읽으면 바로 지운다(`takeSession`). `sessionStorage` 접근 실패는 무시한다.

#### 1.8.4 만료 카운트다운 (App.jsx)

- 정책(`GET /auth/policy`)을 받은 뒤에만 타이머를 시작한다. 받기 전에는 숫자 대체값을 쓰지 않는다.
- `/auth/me`를 `background`로 메뉴 이동 시와 `ui_session_refresh_sec`(기본 60)초마다 호출해 `expires_at`, `server_time`을 받는다. `offset = server_time - Date.now()`.
- 1초마다 남은 시간(`expires_at - (now + offset)`)을 `mm:ss`로 표시한다. 0 이하가 되면 "세션이 만료되었습니다. 다시 로그인하세요."와 함께 로그인 화면으로 이동한다.
- 일반(비 background) API 호출이 만료를 연장하지만 화면은 다음 `/auth/me` 호출 때 갱신된다. 표시 시간은 최대 `ui_session_refresh_sec`초 늦게 연장이 반영될 수 있다. 미확인 경보는 `ui_alert_poll_sec`마다, 비밀번호 변경 성공 후 이동은 `ui_notice_redirect_ms` 뒤에 한다. 관리자가 이 값을 바꾸면 새로고침해야 반영된다.
- 로그아웃 링크: `POST /auth/logout` 후 성공·실패와 무관하게 로그인 화면으로 이동.

#### 1.8.5 새 화면을 만들 때

- `api()`만 쓴다. 401은 자동 처리되므로 화면에서 따로 다루지 않아도 된다.
- 주기적으로 자동 호출하는 요청에는 `background: true`를 꼭 붙인다. 안 붙이면 자리를 비워도 세션이 만료되지 않는다.

### 1.9 계정 CLI

`backend/`에서 가상환경(`.venv`)을 켜고 실행한다. 계정 관리 화면이 없으므로 계정은 CLI로만 만든다.

```
(.venv) user@vm:~/바탕화면/capstone/backend$ flask --app run create-admin admin --name 관리자 --role ADMIN
비밀번호:
비밀번호 확인:
생성 완료: admin (user_id=1, role=ADMIN)
```

| 명령 | 설명 |
|---|---|
| `flask --app run create-admin <id> --name <이름> --role ADMIN\|ANALYST\|VIEWER` | `--name` 필수, `--role` 기본 `ADMIN`. 비밀번호는 프롬프트(2회 확인). 정책 검사 후 Argon2id 해시로 저장. 이미 있는 ID면 실패 |
| `flask --app run unlock-admin <id>` | `locked_until` 제거, 실패 횟수 0. 없는 ID면 실패 |

- `--password`로 비밀번호를 명령줄에 줄 수도 있지만 셸 기록에 남으므로 권장하지 않는다.
- 두 명령은 `admin_audit_log`에 `CREATE` / `UNLOCK`을 남긴다(작업자·IP는 NULL).
- `unlock-admin`은 DB의 잠금만 푼다. 없는 ID·비활성 계정의 메모리 가짜 잠금(`_ghost`)은 지우지 않는다.
- 나중에 설치 스크립트(`install.sh`)가 `create-admin`을 호출할 예정이다.

### 1.10 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 Argon2id** (`argon2-cffi`, 기본 m=19MiB·t=2·p=1, `.env`의 `ARGON2_*`) | 명세 권장안. 기본값은 OWASP 최소 권장치다. 서버 성능에 맞춰 코드 수정 없이 조절한다. bcrypt의 72바이트 절단 문제가 없다. 로그인 성공 시 `check_needs_rehash`로 파라미터가 달라졌으면 재해시해 점진 업그레이드 |
| **Q2 정책 값을 TB_25에** (`SETTINGS_CACHE_SEC` 캐시, 기본 60초) | 코드 수정 없이 시스템 설정 화면(영역 8)에서 바꿀 수 있다. 관리자가 화면에서 바꿀 값은 DB, 설치 환경마다 다른 값은 `.env`, 문구·상태코드·프로토콜 상수는 코드(0.3). 요청마다 읽는 비용을 캐시로 줄였다. 번호 03은 파싱 영역이 쓰도록 비워 둠 |
| **Q3 계정 생성은 CLI** | 기능정의서에 계정 관리 화면이 없다. 첫 관리자는 서버 쪽에서 만드는 편이 안전하다. 설치 스크립트가 호출 가능 |
| **Q4 `/api/*` 전체 로그인 필수** (화이트리스트) | 새 API를 만들면 기본이 "막힘"이라 실수로 열릴 일이 없다. 기존 라우트를 고치지 않고 `g.auth_user`로 작업자가 기록되게 했다 |
| **Q5 세션** | 유휴 30분 슬라이딩 + 절대 12시간(탈취된 세션이 무한히 살아남는 것 방지). 경보 배지 폴링(`X-Background`)이 세션을 영원히 살리지 않게 활동에서 제외. 동시 로그인 허용(분석가 여러 PC) |
| **Q6 잠금** | 계정당 5회 실패 → 15분. 잠김 사실은 알리되 남은 횟수는 숨겨 추측 단서를 줄인다. 없는 ID·비활성·잠금 중에도 더미 해시를 검증해 응답 시간으로 계정 존재 여부를 알아내지 못하게 한다(타이밍 공격 대응). 잠금 중 시도는 기간을 늘리지 않아 타인이 계속 시도해 계정을 영구 잠그지 못한다. IP 제한은 두지 않는다 |
| **Q7 쿠키·CSRF** | `HttpOnly`(스크립트가 못 읽음), `SameSite=Strict`(다른 사이트가 시킨 요청에 쿠키 미전송), JSON 강제(폼 전송 차단)와 Origin 검사(보조). 로그인 때 새 토큰을 발급해 세션 고정 방지. 비밀번호 변경 시 다른 세션을 모두 종료해 탈취된 세션을 끊는다 |
| **Q8 비밀번호** | 10~128자, 영문·숫자·특수문자 모두. 상한(`auth.password_max_length`, 기본 128)은 매우 긴 입력으로 해시 연산을 부풀리는 공격 방지. 서버 검사가 최종이고 화면 체크리스트는 안내용. 현재 비밀번호를 5회 틀리면 세션 종료(이미 탈취된 세션으로 비밀번호를 알아내는 시도 차단). `PASSWORD_CHANGE` 감사에는 해시를 넣지 않는다 |
| **Q18(b) 계정 존재 비노출 강화** (보안 점검) | 더미 해시만으로는 부족했다. (1) 검증을 `and` 뒤에 둔 단락 평가 때문에 긴 비밀번호는 해시 계산을 건너뛰어 시간이 달라졌다 -> 항상 128자로 잘라 검증하고 길이 판정은 뒤에서 한다. (2) 같은 ID 동시 요청은 행 잠금 유무에 따라 대기 시간이 갈렸다 -> `pg_advisory_xact_lock`으로 login_id별 직렬화(없는 ID 포함). (3) 실제 계정만 5회 후 423이 나오면 존재가 드러난다 -> 없는 ID·비활성 계정에도 메모리 가짜 잠금(`_ghost`, 최대 `AUTH_GHOST_MAX`=10000개) |
| **Q19(b) 동시 처리 상한** | Argon2는 요청 하나가 19MiB를 쓴다. 요청이 몰리면 메모리·CPU가 고갈된다. IP 제한은 두지 않고(Q6), 자원 고갈만 `AUTH_MAX_CONCURRENT`(기본 4)로 막아 초과 시 429. IP 기반 대응은 SIEM 탐지 규칙에서 처리할 예정 |
| **fail-closed** | `require_writable`이 사용자 불명(None)이면 통과가 아니라 401. 문제가 생기면 허용이 아니라 거부 쪽으로 실패 |
| **디버그·기본값** | 디버거는 원격 코드 실행이 가능하므로 `FLASK_DEBUG=1`일 때만. `APP_PROFILE` 기본은 `prod`. 본문 `MAX_REQUEST_BYTES`(기본 64KiB) 제한, `X-Frame-Options`, `nosniff` |
| **절대 만료 판정 수정** | 이전에는 `expires_at`만 보아 절대 만료가 활동 갱신 전까지 판정되지 않을 수 있었다. 이제 첫 요청부터 `created_at + absolute`를 직접 검사 |
| **ApiError 미사용** | 이 프로젝트의 `ApiError`는 처리하면서 롤백한다. 로그인 실패 횟수와 `login_history`는 실패 응답과 함께 커밋돼야 하므로, auth 서비스는 예외 대신 `(상태, 본문, 토큰)`을 반환하고 라우트가 그대로 응답한다 |
| **`SELECT ... FOR UPDATE`** | 같은 계정으로 동시에 들어온 로그인·비밀번호 변경이 실패 횟수를 덮어쓰거나 잠금을 건너뛰지 않게 행을 잠근다 |

---

## 2장 로그 수집 관리

기능정의서 2차 No 25–54. Syslog 수신, REST API 수집, 파일 업로드로 원본 로그를 `raw_log`에 저장하고, 수집 상태·통계·오류·이력을 제공한다. 파싱은 3장이 맡으므로 원문 그대로 둔다. 인증·가드·설정 원칙은 0장과 1장을 먼저 읽는다.

> systemd 유닛 예시(2.8.3)는 VM에서 적용해 검증하지 않았다.
> VM에서 확인됐다고 전달받은 것: rsyslog 연동, 같은 원문 2건 모두 저장, `ensure_partitions(14)`가 DEFAULT의 행을 `raw_log_2028_01`로 이동, SIGTERM 종료 시 버퍼 저장, 재시작 중 보낸 로그가 rsyslog 디스크 큐를 거쳐 약 10초 안팎에 유실 없이 도착, 전체 테스트 244 passed / 1 skipped / 1 xfailed(skip·xfail은 파티션 함수 소유자 권한 관련).

### 2.1 개요와 기능정의서 매핑

세 가지 경로로 원본 로그를 `raw_log`에 저장한다. 파싱은 영역 3 몫이라 원문 그대로 둔다.

| 경로 | 방식 | 주체 |
|---|---|---|
| Syslog 수신 | UDP·TCP 실시간 | 수집기(`python -m collector`) |
| REST API 수집 | cron 주기로 JSON 배열 GET | 수집기 |
| 파일 업로드 | 웹이 파일을 받고, 수집기가 적재 | 웹(접수) + 수집기(처리) |

| 기능정의서 No | 기능 | 구현 위치 |
|---|---|---|
| 25–36 | 수집 대상 등록·조회·수정·삭제 | `routes/collect_target.py` (이전 문서 10~18단계 + 이번 검증 추가) |
| 37–38 | 자동 수집 | 수집기 |
| 39 | Syslog 수신, 수신 시각·송신 대상·원문 저장 | `collector/sources.py` `udp_loop`, `TcpServer`, `store.py` |
| 40 | REST API 수집, 이력 기록 | `sources.py` `RestScheduler`, `collect_rest` |
| 41–42 | 로그 파일 업로드 | `routes/collect.py` `upload` + `sources.py` `process_one_upload` |
| 43–44 | 중복 로그 식별(원문·시각 기준) | `store.py` `insert_rows`, `framing.dedup_hash`. **업로드·REST에만 적용, Syslog는 적용하지 않음**(Q14, 2.6.3) |
| 45–47 | 수집 통계(대상별 건수, 기간) | `GET /api/collect/stats` |
| 48–49 | 수집 오류(대상, 시각, 원인, 메시지) | `GET /api/collect/errors` |
| 50–52 | 수집 이력(일시, 대상, 건수, 최신순) | `GET /api/collect/jobs` |
| 53–54 | 기간·대상 필터 | `from`, `to`, `target_id` 쿼리 |

명세 외 추가: 수집기 상태(heartbeat), 미등록 송신지 집계, cron 미리보기, 월 파티션 보장 함수, REST 내부 주소 차단(SSRF), 역할별 권한(대상 관리 ADMIN만).

### 2.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `collector/__main__.py` | 진입점. 소켓 열기, 스레드 시작, 종료 처리, heartbeat |
| `collector/sources.py` | Syslog UDP/TCP 수신, REST 스케줄러·수집, 업로드 처리 |
| `collector/store.py` | 수신 버퍼, 배치 저장, 중복 제거, Syslog 수집 구간(`collect_job`), 통계 |
| `collector/framing.py` | 순수 함수: 디코딩, TCP 프레이밍, 구간 계산, cron 계산 (DB·소켓 없음) |
| `collector/netpolicy.py` | REST 대상 주소 판정(SSRF). 허용 목록 파싱, 내부 주소 판정, DNS 해석 후 전체 IP 검사. Flask에 의존하지 않아 웹도 import |
| `routes/collect.py` | 업로드, 수집 상태·통계·오류·이력, cron 미리보기 API |
| `routes/collect_target.py` | 대상 CRUD. REST 검증(URL, 내부 IP 리터럴, cron, 토큰 이름), Syslog IP 중복 검사, 기본 포트 설정, 변경은 `require_admin` |
| `services/common.py` | `require_admin`(ADMIN만, 사용자 불명이면 401, fail-closed)을 추가 |
| `tests/test_collect_*.py` | 수집 테스트 6개(`pure`, `syslog`, `rest`, `api`, `hardening`, `policy`) |
| `routes/auth.py` | 가드에 업로드 경로 multipart 예외(`MULTIPART_PATHS`) 추가 |
| `database/07_collect.sql` | 인덱스, DEFAULT 파티션, `ensure_partitions()`, 수집 설정 시드 (여러 번 실행해도 안전) |
| `database/init_db.sh` | `ALL`에 `07` 추가 |
| `tools/send_syslog.py` | 테스트 Syslog 송신 |
| `tools/fake_log_api.py` | 테스트용 가짜 REST API |
| `config.py`, `.env.example` | 수집기·업로드 환경변수 |
| `requirements.txt` | `croniter>=2.0` 추가 |

#### 프론트 (`frontend/src/`)

| 파일 | 역할 |
|---|---|
| `api.js` | `api(path, { form })`: `FormData`면 multipart로 보냄(Content-Type은 브라우저가 boundary와 함께 설정) |
| `pages/CollectPage.jsx` | 탭 3개(수집 대상 / 수집 상태 / 수집 이력), 업로드 버튼, cron 프리셋·미리보기. 역할에 따라 버튼·폼을 숨김(ADMIN: 대상 관리, ADMIN·ANALYST: 업로드, VIEWER: 조회만. 편의용이고 서버가 최종 검사) |

### 2.3 수집기 구조

`python -m collector`는 웹(Flask)과 **별도 프로세스**다. 스레드는 다음과 같다.

| 스레드 | 역할 |
|---|---|
| `syslog-udp` | UDP 소켓 `recvfrom` 루프 |
| `syslog-tcp` | TCP `accept` 루프. 연결마다 `syslog-tcp-<ip>` 스레드를 추가로 만듦 |
| `store-flush` | 버퍼를 `COLLECT_FLUSH_SEC`초 또는 `COLLECT_BATCH_SIZE`건마다 DB에 저장, 구간 마감, 대상 목록 갱신 |
| `rest-scheduler` | REST 대상 일정 확인, 실행마다 `rest-<id>` 스레드 |
| `upload` | 대기 중인 업로드 작업 처리 (`UPLOAD_POLL_SEC` 주기) |
| `heartbeat` | `service_status`(COLLECTOR) 갱신 |

```mermaid
flowchart LR
    S["송신 장비 / rsyslog"] -- "UDP·TCP 5514(514)" --> R["수신 스레드<br/>디코딩 · 프레이밍"]
    R -- "IP 확인 (등록·활성 대상만)" --> B["메모리 버퍼"]
    R -. "미등록 IP는 버리고 집계" .-> U["unknown 집계"]
    B -- "1초 또는 500건" --> F["store-flush<br/>중복 제거 · INSERT"]
    F --> DB[("PostgreSQL<br/>raw_log · collect_job")]
    A["REST 스케줄러<br/>cron(KST)"] -- "GET ?since=" --> API["외부 REST API"]
    API --> A --> DB
    W["웹 업로드 API"] -- "파일 + upload_file + collect_job RUNNING" --> DB
    UP["upload 스레드"] -- "작업 가져와 적재" --> DB
    H["heartbeat"] -- "10초마다" --> DB2[("service_status")]
```

핵심 규칙:

- **수신 스레드는 버퍼에 넣기만 한다.** DB 작업은 저장 스레드가 모아서 한다. `received_at`은 잠금 안에서 찍는다(저장 시점의 cutoff 이전 로그가 모두 버퍼에 있음을 보장).
- **대상 식별**: 소켓의 출발지 IP(IPv4-mapped IPv6는 IPv4로 변환)가 활성 `SYSLOG` 대상의 `ip_address`와 같을 때만 저장한다. 대상 목록은 `collect.target_refresh_sec`마다 다시 읽는다. 첫 목록을 읽기 전에는 수신 스레드를 시작하지 않는다.
- **TLS 대상**: 수신하지 않는다. 구간마다 `FAIL`(`error_cause='TLS 미지원'`) 1건만 남긴다.
- **TCP 연결 수락 규칙**(`TcpServer._admit`): 미등록·비활성 IP의 연결은 **받자마자 끊고** `dropped_unknown`에 집계한다(스레드를 만들지 않음). TLS 대상도 거절. 활성 대상이라도 IP당 동시 연결 `SYSLOG_MAX_TCP_CONN_PER_IP`(4), 전체 `SYSLOG_MAX_TCP_CONN`(100)을 넘으면 끊고 오류로 센다. 유휴 `SYSLOG_TCP_IDLE_SEC`(60초)가 지나면 끊는다.
- **중복 제거 없음(Syslog)**: 저장 시 `insert_rows(..., dedup_min=None)`으로 검사 없이 모두 저장한다. 해시(`dedup_hash`)는 그대로 계산해 저장한다. 업로드·REST만 `collect.dedup_window_min`을 쓴다.
- **DB 장애**: 저장 실패 시 버퍼에 되돌렸다가 다음 주기에 다시 저장한다. 버퍼가 건수(`COLLECT_BUFFER_MAX`) 또는 원문 바이트 합계(`COLLECT_BUFFER_MAX_BYTES`, 128MB) 상한을 넘으면 새 로그를 버리고 오류와 `buffer_dropped`로 센다.
- **종료**: `SIGINT`/`SIGTERM` → 수신 중단 → TCP 연결 정리 → 남은 버퍼 저장 → `service_status`를 `DOWN`으로 기록.
- **파일 권한**: 수집기는 시작할 때 `umask 077`을 건다(만드는 파일은 소유자만). 셸 리다이렉트로 만든 `collector.log`는 셸이 만들므로 직접 `chmod 600` 한다.
- **기동 복구**(`Store.recover`): 이전 프로세스가 남긴 `RUNNING` Syslog 구간 중 끝난 것은 `SUCCESS`로 닫고 현재 구간이면 이어 쓴다. REST(AUTO) `RUNNING`은 `FAIL`(`수집기 재시작`)로 바꾼다.
- **Syslog 메시지 처리**:
  - UDP: 데이터그램 하나가 메시지 하나. 끝의 CR/LF/NUL 제거, `SYSLOG_MAX_MESSAGE_BYTES`로 절단.
  - TCP(`TcpFramer`, RFC 6587): 첫 바이트가 숫자면 octet-counting(`<길이> <메시지>`), 아니면 LF 구분. 길이 필드는 10자리까지. 상한을 넘는 메시지는 앞부분만 저장하고 나머지는 버린다. 연결이 끝날 때 줄바꿈 없는 마지막 메시지도 저장한다.
  - 디코딩: UTF-8 → CP949 순. 둘 다 실패하면 `replace` 디코딩. NUL 문자는 제거(PostgreSQL TEXT가 거부).
  - 파싱하지 않는다. 우선순위(`<38>`) 등도 원문에 그대로 둔다.

### 2.4 API 명세

모두 `/api` 아래이며 로그인이 필요하다(1장의 가드). 권한(Q15): **대상 등록·수정·삭제는 ADMIN만, 업로드는 ADMIN·ANALYST, 조회(목록, 상태, 통계, 오류, 이력, cron 미리보기)는 모든 로그인 사용자**.

#### 2.4.1 수집 대상 (기존 + 추가 검증)

`GET/POST /api/collect-targets`, `PUT/DELETE /api/collect-targets/<id>`는 기존 그대로다. **등록·수정·삭제는 ADMIN만**(`require_admin`, Q15): ANALYST·VIEWER는 403 `관리자(ADMIN)만 변경할 수 있습니다.`, 사용자 불명은 401. 목록 조회는 로그인한 모두가 가능하다. 파서가 자동으로 만드는 **내부 수집 대상**(`parse.self_target_name`, 3.9)은 목록과 수집 통계에서 숨기고, 수정·삭제는 400 `시스템 내부 수집 대상은 변경할 수 없습니다`, 같은 이름으로 등록은 `이 이름은 시스템 내부 수집 대상이 사용합니다`로 거절한다. 추가된 검증:

| 조건 | 응답 |
|---|---|
| `REST_API`인데 `api_url`이 http/https 아님 | 400 `api_url은 http:// 또는 https:// 주소여야 합니다` |
| `REST_API`인데 `api_url`의 호스트가 **IP 리터럴**이고 내부 주소(loopback·사설·링크로컬·예약 등)인데 허용 목록(`REST_ALLOWED_PRIVATE`)에 없음 | 400 `내부망 주소는 허용 목록(REST_ALLOWED_PRIVATE)에 등록된 경우에만 사용할 수 있습니다` (도메인은 등록 시 판정하지 않고 수집기가 연결 직전에 판정) |
| `REST_API`인데 `collect_cron`이 비었거나 50자 초과, 형식 오류, **실행 시각이 없는 식**(`0 0 30 2 *`) | 400 `collect_cron 형식이 올바르지 않습니다 (예: 0 2 * * *)` |
| `api_credential_ref`가 `REST_TOKEN_PREFIX`(기본 `COLLECT_TOKEN_`) + 대문자·숫자·`_` 1~50자 형식이 아님 | 400 `인증 참조 이름은 COLLECT_TOKEN_으로 시작하는 대문자·숫자·_만 쓸 수 있습니다` (비우면 인증 없이 요청) |
| 활성 `SYSLOG` 대상이 같은 IP로 이미 있음 | 409 `이 IP로 등록된 Syslog 수집 대상이 이미 있습니다` (DB의 부분 유니크 인덱스 `uq_collect_target_syslog_ip`와 동시 등록 경합도 같은 409) |

`SYSLOG` 대상의 `syslog_port`가 비어 있으면 `system_setting`의 `collect.syslog_default_port`(514)를 채운다. 이 포트는 **안내용**이다. 수집기는 포트 하나(`SYSLOG_PORT`)만 열고 대상별 포트로 구분하지 않는다.

#### 2.4.2 POST /api/collect-targets/<target_id>/uploads (No 41–42)

파일 업로드 접수. `multipart/form-data`, 필드 이름 `file`.

```
curl -b cookies.txt -H 'Origin: http://192.168.56.151:31345' \
     -F file=@auth.log http://192.168.56.151:31345/api/collect-targets/3/uploads
```

성공 202:

```json
{ "job_id": 12, "file_id": 5, "status": "RUNNING", "retry": false }
```

웹은 파일을 저장하고 작업(`collect_job`, `MANUAL`, `FILE_UPLOAD`, `RUNNING`)만 만든다. 적재는 수집기가 한다. 수집기가 꺼져 있으면 작업은 `RUNNING`으로 남는다(부록 C.2).

| 상태 | 의미 |
|---|---|
| 202 | 접수됨. `retry`가 true면 직전 실패 파일의 재처리 |
| 400 | 파일 없음, 빈 파일, 압축 파일(`압축을 풀어서 올려 주세요`), 비활성 대상 |
| 401 | 로그인 필요 |
| 403 | VIEWER(업로드는 ADMIN·ANALYST만. `require_writable`), 또는 `Origin` 헤더 없음/불일치 |
| 404 | 없는 대상 |
| 409 | `이미 업로드한 파일입니다` (같은 SHA-256, 동시 업로드 포함) |
| 413 | `UPLOAD_MAX_BYTES`(기본 50MB) 초과 |
| 507 | 저장 후에도 `UPLOAD_DIR` 디스크에 `UPLOAD_MIN_FREE_BYTES`(기본 1GB)가 남지 않음 `저장 공간이 부족합니다` |

- 이 경로만 multipart를 허용한다(`MULTIPART_PATHS`, 정확히 `POST /api/collect-targets/<숫자>/uploads`). 그 외 경로는 JSON 강제(415)가 그대로다.
- 본문 상한은 요청 안에서 `request.max_content_length`를 `UPLOAD_MAX_BYTES`로 올려 이 요청에만 적용한다. 가드는 본문을 읽지 않으므로 순서 문제가 없다.
- **Origin 필수**: multipart는 교차 출처 `<form>`이 사전 요청 없이 보낼 수 있는 형식이라 JSON 강제의 CSRF 방어가 빠진다. 대신 `Origin`이 없으면 403이다. 브라우저는 POST에 항상 `Origin`을 붙인다. `curl`로 시험할 때는 `-H 'Origin: ...'`을 직접 붙인다.
- 저장: `UPLOAD_DIR/<sha256>`(디렉터리 0700, 임시 파일 0600). 원래 이름은 표시용으로만 `upload_file.original_name`에 저장(디렉터리 부분 제거, 255자).
- **압축 거절**: 확장자(`.gz .zip .bz2 .xz .7z .rar .tar` 등)나 매직 바이트로 판별. 수집기는 평문만 읽는다.
- **중복 파일**: 같은 SHA-256이 이미 있으면 409. 단, 그 파일의 **마지막 작업이 `FAIL`이고 같은 대상**이면 기존 파일로 새 작업을 만들어 재처리한다(감사 메시지 `재처리 요청`).
- 감사 로그: `CREATE` / `upload_file`(재처리면 `collect_job`), 메뉴 `로그 수집 관리`.
- DB 기록이 실패하면 이번 요청이 만든 파일만 지운다. 임시 파일(`.part-*`)은 앱 시작 시 1시간 넘은 것을 정리한다(진행 중인 업로드는 남김).
- 업로드 처리 중 수집기에서 예상 못 한 예외가 나면 그 작업을 `FAIL`(`처리 중 오류`)로 마감하고 다음 작업으로 넘어간다(같은 작업을 계속 잡아 큐가 막히지 않게).

#### 2.4.3 GET /api/collect/status (No 45)

```json
{
  "collector": {
    "status": "UP",
    "last_heartbeat_at": "2026-11-29T13:20:11.100Z",
    "alive": true,
    "message": { "...": "2.5 참고" }
  },
  "stale_sec": 30
}
```

`alive`는 서버 시각 기준 `now() - last_heartbeat_at <= collect.heartbeat_stale_sec`이다. 수집기 행이 없으면 `status: null`, `alive: false`, `message: {}`. 화면은 `alive`가 false면 "중지"로 표시한다(`status`가 `UP`으로 남아 있어도).

#### 2.4.4 GET /api/collect/stats (No 46–47)

쿼리: `from`, `to` (`YYYY-MM-DD`, KST 날짜, 종료일 당일 포함). 생략하면 **오늘**(KST). 형식 오류·시작>종료는 400.

```json
[
  { "target_id": 3, "name": "web-01", "collect_method": "SYSLOG", "last_collected_at": "2026-11-29T13:19:58.000Z",
    "job_count": 2, "collected_count": 1520, "duplicate_count": 14 }
]
```

삭제되지 않은 모든 대상이 나온다(작업이 없으면 0). 건수는 기간 안에 **시작한 작업**(`collect_job.started_at`)의 합계다(부록 C.2).

#### 2.4.5 GET /api/collect/errors (No 48–49), GET /api/collect/jobs (No 50–54)

공통 쿼리: `from`, `to`(위와 같되 **생략하면 제한 없음**), `target_id`, `page`(0부터), `size`(기본 50, 1~200). `errors`는 `status`가 `FAIL` 또는 `PARTIAL`인 작업만, `jobs`는 전체. 최신순(`started_at DESC, job_id DESC`).

```json
{
  "content": [
    { "job_id": 12, "target_id": 3, "target_name": "web-01", "collect_method": "FILE_UPLOAD", "trigger_type": "MANUAL",
      "started_at": "...", "finished_at": "...", "status": "FAIL",
      "collected_count": 0, "duplicate_count": 0,
      "error_cause": "인코딩 감지 실패", "error_message": "UTF-8 · CP949 로 읽을 수 없는 파일입니다.",
      "file_id": 5, "original_name": "auth.log" }
  ],
  "total": 1, "page": 0, "size": 50
}
```

숫자가 아닌 `target_id`/`page`/`size`는 400.

#### 2.4.6 GET /api/collect/cron-preview

`?expr=<cron>` → 다음 실행 시각 3개(KST, 분 단위 ISO). 형식 오류·비어 있음·50자 초과·실행 시각이 없는 식은 400 `collect_cron 형식이 올바르지 않습니다 (예: 0 2 * * *)`(대상 등록과 같은 검사 함수 `cron_error`).

```json
{ "next": ["2026-11-29T22:15+09:00", "2026-11-29T22:20+09:00", "2026-11-29T22:25+09:00"] }
```

#### 2.4.7 상태코드 요약

| 코드 | 이 영역에서의 의미 |
|---|---|
| 202 | 업로드 접수 |
| 400 | 입력 오류(날짜·숫자·cron·URL, 빈 파일, 압축 파일, 비활성 대상) |
| 401 | 로그인 필요 |
| 403 | 대상 변경에 ADMIN이 아닌 사용자, 업로드에 VIEWER, Origin 불일치(업로드는 Origin 없음도) |
| 404 | 없는 대상 |
| 409 | 중복 파일, 활성 Syslog IP 중복, 이름 중복 |
| 413 | 업로드 크기 초과 (그 외 경로는 `MAX_REQUEST_BYTES` 64KiB 초과) |
| 507 | 업로드 저장 공간 부족 |
| 415 | 업로드 외 변경 요청이 JSON 아님 |

### 2.5 service_status 메시지 형식

수집기가 `heartbeat_sec`(10초)마다 `service_status`(`service_code='COLLECTOR'`, `name='수집기'`, `version='0.1.0'`)를 UPSERT한다. `message`는 JSON 문자열이다(07에서 컬럼을 `TEXT`로 변경).

```json
{
  "syslog": { "port": 5514, "protocols": ["UDP", "TCP"], "bind": "0.0.0.0" },
  "received_total": 1534,
  "stored_total": 1520,
  "duplicate_total": 14,
  "dropped_unknown": [ { "ip": "10.0.0.9", "count": 42, "last_seen": "2026-11-29T13:19:50.000Z" } ],
  "buffer_dropped": 0,
  "errors_recent": 0
}
```

| 필드 | 설명 |
|---|---|
| `syslog` | 수집기가 열고 있는 포트·프로토콜. 화면의 "수신 포트" 안내에 쓴다 |
| `received_total`, `stored_total`, `duplicate_total` | 프로세스 시작 이후 누적(재시작하면 0) |
| `dropped_unknown` | 미등록(또는 비활성) 송신지 IP별 버린 건수, 많은 순 상위 20개. 최대 `COLLECT_UNKNOWN_MAX`개 추적 |
| `buffer_dropped` | 버퍼 상한(건수·바이트) 초과로 버린 메시지 누적. 0이 아니면 DB 저장이 수신을 못 따라가거나 DB 장애가 길었다는 뜻 |
| `errors_recent` | **직전 heartbeat 이후** 오류 건수. 읽으면 0으로 돌아간다 |

`status` 값: `UP`(직전 주기에 오류 없음), `DEGRADED`(직전 주기에 오류가 있었음, 다음 주기에 오류가 없으면 `UP`), `DOWN`(정상 종료 시). 비정상 종료(`kill -9`, 전원)는 `DOWN`을 못 남기므로 `last_heartbeat_at`의 나이로 판단한다(`alive`).

### 2.6 테이블 사용과 기록 규칙

DDL은 `02_log_collect.sql`, `04_...`, `07_collect.sql`에 있다.

#### 2.6.1 collect_job (TB_08)

| 컬럼 | Syslog | REST API | 파일 업로드 |
|---|---|---|---|
| `collect_method` | `SYSLOG` | `REST_API` | `FILE_UPLOAD` |
| `trigger_type` | `AUTO` | `AUTO` | `MANUAL` |
| `file_id` | NULL | NULL | `upload_file.file_id` |
| `started_at` | **수집 구간 시작**(UTC) | 실행 시작 시각 | 접수 시각(`now()`) |
| `finished_at` | 구간 끝(마감 시) | 종료 시각 | 처리 완료 시각 |
| `collected_count` | 구간 안 저장 건수 누적 | 저장 건수 | 저장 줄 수 |
| `duplicate_count` | **항상 0**(Syslog는 중복 제거 안 함) | 중복으로 제외한 건수 | 중복으로 제외한 줄 수 |

`status`와 전이:

| 상태 | 의미 |
|---|---|
| `RUNNING` | 진행 중. Syslog는 구간이 끝날 때까지 건수가 누적된다. 업로드는 수집기가 가져가기 전 |
| `SUCCESS` | 정상 종료 |
| `PARTIAL` | 일부만 저장됨. Syslog 구간 중 저장 오류가 있었거나 업로드 일부 묶음 실패 |
| `FAIL` | 실패. `error_cause`(짧은 원인)와 `error_message`(상세)를 채움 |

**Syslog 구간**: 대상별로 `collect.syslog_job_window_min`(기본 60, 1~1440)분 단위 구간 하나가 작업 1건이다. 구간은 **KST 자정 기준**으로 자른다(예: 60분이면 00:00–01:00, ...). 1440의 약수가 아니면 하루의 마지막 구간은 다음 KST 자정에 끝난다. 그 구간에 저장된 로그가 없으면 작업을 만들지 않는다. 구간 값을 바꾸면 현재 구간이 끝난 다음 구간부터 적용된다. 구간이 끝나면 `SUCCESS`(저장 오류가 있었으면 `PARTIAL`)로 닫고 `finished_at`을 구간 끝으로 둔다.

`error_cause` 값(고정 문구):

| 값 | 발생 |
|---|---|
| `TLS 미지원` | TLS로 등록된 Syslog 대상 (구간당 1건) |
| `저장 오류` | Syslog 구간 내내 저장 실패 / 업로드·REST 저장 실패 |
| `처리 중 오류` | 업로드 처리 중 예상 못 한 예외. 작업을 `FAIL`로 마감하고 다음 작업으로 넘어감 |
| `수집기 재시작` | 수집 도중 종료된 REST(AUTO) 작업을 기동 시 정리 |
| `URL 오류`, `HTTP 오류`, `연결 실패`, `REST API 응답 시간 초과`(소켓 읽기 시간 또는 전체 시간 `REST_TOTAL_TIMEOUT_SEC` 초과), `응답 크기 초과`, `JSON 형식 아님` | REST 수집 실패 |
| `내부 주소 차단` | REST 대상 호스트를 연결 직전에 DNS 해석한 IP 중 하나라도 내부 주소이고 `REST_ALLOWED_PRIVATE`에 없음. 메시지에 해석된 IP와 이유 |
| `인증 참조 이름 형식 오류`, `인증 정보 없음` | `api_credential_ref`가 접두사 규칙에 맞지 않음 / 같은 이름의 환경변수가 없음 |
| `파일 읽기 실패`, `인코딩 감지 실패` | 업로드 처리 실패 |

#### 2.6.2 raw_log (TB_09)

| 컬럼 | 값 |
|---|---|
| `received_at` | 수집기가 받은 시각(UTC). Syslog는 수신 시각, REST는 실행 시작 시각, 업로드는 처리 시작 시각 |
| `target_id`, `job_id`, `log_type_code` | 대상, 작업, 대상의 로그 유형 |
| `sender_ip` | Syslog는 출발지 IP, REST·업로드는 NULL |
| `raw_message` | 원문. REST는 항목 하나를 `json.dumps`한 문자열, 업로드는 빈 줄을 뺀 한 줄 |
| `dedup_hash` | 원문 문자열의 SHA-256 hex |

월 파티션이 없는 시각의 행은 `raw_log_default`에 들어간다(INSERT 실패 방지). 07의 `ensure_partitions(months_ahead)`가 이번 달부터 N개월 뒤까지 월 파티션을 만들고, DEFAULT에 이미 쌓인 해당 월 행은 새 파티션으로 옮긴다. 소유자 롤로 실행한다: `SELECT ensure_partitions(2);` (07 적용 시 한 번 실행됨). 정기 실행 타이머는 설치 단계에서 붙인다.

#### 2.6.3 중복 제거 규칙 (No 43–44, Q14)

| 경로 | 중복 제거 |
|---|---|
| **Syslog** | **적용하지 않는다.** 같은 원문도 모두 저장한다. 구간 작업의 `duplicate_count`는 항상 0 |
| REST API | 적용 |
| 파일 업로드 | 줄 단위로 적용. 파일 전체의 중복은 별도로 막는다(2.4.2) |

적용하는 경로의 기준: **같은 `target_id`에서 같은 `dedup_hash`가 `collect.dedup_window_min`(기본 10)분 안에** 이미 `raw_log`에 있거나 같은 묶음 안에 먼저 나왔으면 중복이다. 저장하지 않고 `collect_job.duplicate_count`를 올린다. 묶음은 `COLLECT_BATCH_SIZE`건씩 나눠 검사한다.

**Syslog에 적용하지 않는 이유**: 초 단위 시각만 남기는 장비에서는 같은 초에 실제로 반복된 사건(예: 1초 안의 로그인 실패 두 번)의 원문이 똑같다. 하나로 합치면 반복 행위 탐지(임계 횟수)가 실제보다 적게 센다. 전송 재시도로 인한 중복 가능성보다 탐지 정확도를 우선했다. 해시는 계산해 저장해 두므로 나중에 분석에서 같은 원문을 묶어 볼 수 있다. 같은 원문 2건이 모두 저장됨을 VM에서 확인했다고 전달받았다.

#### 2.6.4 upload_file (TB_07)

`original_name`, `stored_path`(절대 경로), `file_size`, `sha256`(유니크 인덱스 `uq_upload_file_sha256`), `encoding`(수집기가 `UTF-8` 또는 `CP949`로 채움, 감지 실패 시 NULL), `uploaded_by`.
수집기는 `stored_path`가 `UPLOAD_DIR` 안(실경로 기준)일 때만 읽는다.

#### 2.6.5 기타

- `collect_target.last_collected_at`: 로그를 저장할 때 갱신.
- `collect_target.api_credential_ref`: REST 토큰의 **환경변수 이름**. 토큰 원문은 DB에 두지 않는다. 이름은 `REST_TOKEN_PREFIX`(기본 `COLLECT_TOKEN_`)로 시작하고 대문자·숫자·`_` 1~50자여야 한다(`re.fullmatch`). 웹 등록 검증과 수집기가 같은 규칙이라, `DB_PASSWORD`·`SECRET_KEY` 같은 앱 환경변수는 참조할 수 없다. 규칙에 맞지 않으면 `인증 참조 이름 형식 오류`.
- 감사 로그(`admin_audit_log`): 대상 CRUD(기존), 업로드(`CREATE`). 수집기 자체는 기록하지 않는다.

### 2.8 운영

#### 2.8.1 수집 대상 등록 전제

- Syslog: 송신 장비의 IP로 `SYSLOG` 대상을 등록하고 활성으로 둔다. 같은 IP의 활성 Syslog 대상은 하나뿐이다. 프로토콜은 `UDP`/`TCP`(`TLS`는 오류 기록만).
- 같은 VM의 rsyslog가 보낸다면 수집기가 보는 송신 IP는 `127.0.0.1`이다.

#### 2.8.2 수집기 실행·종료

```
user@vm:~/바탕화면/capstone/backend$ .venv/bin/python -m collector
```

수집기 로그를 파일로 남길 때(`python -m collector >> collector.log 2>&1`)는 파일을 셸이 만들므로 `chmod 600 collector.log`로 소유자만 읽게 한다. 종료는 `Ctrl+C` 또는 `SIGTERM`. 남은 버퍼를 저장하고 `service_status`를 `DOWN`으로 남긴 뒤 끝난다. 포트를 열 수 없으면(`OSError`) 로그를 남기고 종료 코드 1로 끝난다. 개발 기본 포트는 5514다.

#### 2.8.3 포트 514와 systemd 예시

514 같은 1024 미만 포트는 root 권한이 필요하다. `setcap`은 시스템 파이썬 전체에 권한이 생겨 쓰지 않고, systemd의 `AmbientCapabilities`로 이 서비스에만 준다.

```ini
# /etc/systemd/system/siren-collector.service  (예시: 경로·사용자는 환경에 맞게 바꾼다. 검증하지 않음)
[Unit]
Description=Siren log collector
After=network.target postgresql.service

[Service]
User=siren
WorkingDirectory=/opt/siren/capstone/backend
EnvironmentFile=/opt/siren/capstone/backend/.env
Environment=SYSLOG_PORT=514
ExecStart=/opt/siren/capstone/backend/.venv/bin/python -m collector
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

`Environment=`은 `EnvironmentFile=`보다 뒤에 쓰면 덮어쓴다. `systemctl daemon-reload` 후 `systemctl enable --now siren-collector`.

#### 2.8.4 rsyslog 송신 설정 (Ubuntu/RHEL 공통)

`/etc/rsyslog.d/90-siren.conf` (개발 VM에서 동작 확인된 설정):

```
# 경보기 SIEM 수집기로 인증 로그 전송 (개발 VM 자기 자신 -> 127.0.0.1:5514/TCP)
# 수집기가 꺼져 있어도 디스크 큐에 쌓아 두었다가 재전송한다.
auth,authpriv.* action(
    type="omfwd" target="127.0.0.1" port="5514" protocol="tcp"
    queue.type="LinkedList" queue.filename="siren_fwd"
    queue.saveOnShutdown="on" action.resumeRetryCount="-1"
)
```

적용: `sudo systemctl restart rsyslog`. 다른 서버에서 보낼 때는 `target`을 수집기 주소로, 운영 포트는 514로 바꾼다(`protocol="udp"`도 가능). 별도 장비는 해당 장비의 IP로 SYSLOG 대상을 등록해야 한다. 시험: `logger -p auth.info "siren test"`.

#### 2.8.5 테스트 도구

```
.venv/bin/python tools/send_syslog.py --host 127.0.0.1 --port 5514 --proto udp --count 5
.venv/bin/python tools/send_syslog.py --proto tcp --octet --message '<13>Nov 29 10:00:00 web-01 app: hello'
```

`--message`의 `{n}`(순번), `{ts}`(RFC3164 시각)를 쓴다. 같은 원문은 중복으로 걸러지므로 `{n}`을 넣는다. 송신 IP가 등록된 대상과 같아야 저장된다.

가짜 REST API:

```
.venv/bin/python tools/fake_log_api.py --port 18080 --token abc123 [--interval 5] [--seed 3]
```

수집 대상: `api_url=http://127.0.0.1:18080/logs`, `api_credential_ref=COLLECT_TOKEN_FAKE_API`, `collect_cron='* * * * *'`. `.env`에 `COLLECT_TOKEN_FAKE_API=abc123`과 **`REST_ALLOWED_PRIVATE=127.0.0.1:18080`**(루프백 주소라 허용 목록이 없으면 `내부 주소 차단`으로 FAIL)을 넣고 수집기를 재시작한다. `GET /logs?since=<ISO8601>`가 그 이후 항목만 JSON 배열로 돌려주고 `Authorization: Bearer <token>`이 틀리면 401이다. 항목은 `--interval`초마다 하나씩 생긴다.


### 2.9 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 수집기는 별도 프로세스** | 명세서 아키텍처 근거. 웹을 재시작하거나 죽어도 수신이 끊기지 않는다. 웹은 접수·조회만 한다 |
| **Q2 포트** | 운영은 systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE`로 514, 개발은 `SYSLOG_PORT=5514`. `setcap`은 파이썬 실행 파일 전체에 권한이 생겨 쓰지 않았다 |
| **Q3 UDP+TCP, TLS 미지원** | 장비 대부분이 UDP/TCP. TLS는 미지원이라 오류로 남겨 사용자가 알게 한다. 포트 하나만 열고 대상은 출발지 IP로 식별하므로 대상별 포트는 안내용 |
| **Q4 출발지 IP로 식별** | 장비가 대상 이름을 보내지 않는다. 미등록·비활성 IP는 버리고 집계해 화면에 보인다. 활성 Syslog는 IP당 1개(부분 유니크 인덱스). 로그 유형 구분은 영역 3 파싱 몫. **한계**: UDP 출발지 IP는 위조할 수 있다 |
| **Q5 Syslog 이력은 구간 작업** | 로그마다 작업을 만들면 이력이 무의미하게 늘어난다. 구간(기본 60분)마다 1건, 진행 중에는 `RUNNING`으로 건수가 올라간다. 수집 자체는 실시간 |
| **Q6 배치 저장** | 건마다 INSERT/커밋하면 느리다. 1초 또는 500건 단위로 묶는다 |
| **Q7 중복** (Q14로 수정) | 업로드·REST는 같은 대상 + 같은 원문 해시가 10분 안이면 저장하지 않고 건수만 센다(같은 파일·같은 응답을 다시 읽는 일이 흔함). 같은 파일 재업로드는 거절하되, 직전 처리가 실패했으면 같은 대상에 한해 재처리. **Syslog는 제외**(Q14) |
| **Q8 REST는 범용 JSON 수집기** | 외부 API마다 형식이 달라 항목 원문을 그대로 저장한다. Bearer 토큰은 `.env` 변수 이름(접두사 `COLLECT_TOKEN_`)을 참조해 DB에 비밀이 들어가지 않고, 접두사 규칙으로 앱 비밀(`DB_PASSWORD` 등)을 못 가리키게 한다. `?since=` 증분 수집(마지막 `SUCCESS` 작업의 시작 시각). 시연용 가짜 API 제공. 3xx 리다이렉트는 따라가지 않는다 |
| **Q9 업로드** | 50MB 제한, `UPLOAD_DIR/<sha256>`로 보관해 이름 충돌·경로 조작을 막는다. 웹은 접수만 하고 수집기가 적재해 웹 요청이 오래 걸리지 않는다. UTF-8 → CP949(한국 Windows 로그)로 읽고 압축은 거절. multipart는 업로드 경로만 허용하고 대신 Origin을 필수로 한다 |
| **Q10 수집 상태 화면** | 수집기는 웹과 분리돼 있어 heartbeat로 살아 있는지 알린다(10초, 30초 넘으면 중지). 대상별 건수, 오류, 미등록 송신지를 한 화면에서 본다 |
| **Q11 테스트 송신** | Python 스크립트와 VM 자기 rsyslog로 시험. Rocky VM 송신은 영역 3에서 추가 |
| **Q12 REST 주기는 cron** | 표준 표기, `croniter` 사용. 화면에 프리셋 3개(5분, 1시간, 매일 02시)와 다음 실행 미리보기. 놓친 회차는 따라잡지 않고(수집기가 꺼져 있던 동안의 회차를 몰아서 실행하면 외부 API에 부하), 이전 실행이 진행 중이면 그 회차를 건너뛴다. 기준 시간대는 KST |
| **Q13 파티션** | `raw_log`가 월 파티션이라 파티션이 없는 달의 INSERT가 실패한다. DEFAULT 파티션으로 유실을 막고 `ensure_partitions()`로 미리 만든다. 정기 실행은 설치 단계에서 타이머로 |
| **Q14 Syslog는 중복 제거 안 함** | 초 단위 시각만 남기는 장비에서 같은 초에 실제로 반복된 사건이 하나로 합쳐지면 반복 행위 탐지가 덜 센다. 재전송 중복 방지보다 탐지 정확도를 우선. 업로드·REST만 `collect.dedup_window_min`으로 제외. 구간 `duplicate_count`는 항상 0 |
| **Q15 권한 분리** | 수집 대상은 "설정"이라 ADMIN만 등록·수정·삭제한다(테이블 명세서의 역할 정의: ADMIN=설정 변경). 업로드는 운영 작업이라 ADMIN·ANALYST, VIEWER는 조회만. `require_admin`은 사용자를 알 수 없으면 401로 거부(fail-closed). 화면은 역할에 따라 버튼·폼을 숨기지만 편의일 뿐 서버가 최종 검사 |
| **Q16 SSRF 방어** | REST 수집은 서버가 관리자가 입력한 URL로 요청을 보낸다. (1) http/https만, 리다이렉트 미추적. (2) **연결 직전에 DNS를 해석해 나온 모든 IP를 검사**하고 내부 주소(loopback·사설·링크로컬·예약·멀티캐스트·미지정)는 `REST_ALLOWED_PRIVATE` 허용 목록에 없으면 `내부 주소 차단`으로 FAIL. (3) 실제 연결은 **검사한 IP로만** 하고 Host 헤더·TLS SNI·인증서 검증은 원래 이름을 쓴다(검사와 연결 사이에 DNS 응답이 바뀌는 DNS rebinding 방지). (4) 환경 프록시 설정은 무시. (5) 응답 크기·시간 제한(전체 시간 포함). (6) 판정 규칙은 `collector/netpolicy.py` 한 곳이고 웹 등록 검증도 이를 쓴다(IP 리터럴만 검사, 도메인은 DNS가 바뀔 수 있어 수집기가 판단). 허용 목록은 `IP:포트`나 CIDR로 좁게 쓴다 |
| **TCP·버퍼 방어** | 미등록 IP의 TCP는 스레드를 만들기 전에 끊는다. IP당 연결 상한 4, 유휴 60초. 버퍼는 건수와 **바이트** 상한을 둔다(메시지 하나가 8KB라 건수만으로는 최대 800MB까지 가능) |
| **수신 스레드는 큐에 넣기만** | UDP는 처리가 늦으면 커널이 패킷을 버린다. 수신 루프에서 DB를 기다리지 않는다 |

---

## 3장 로그 조회·파싱·정규화

기능정의서 2차 No 55–85. 수집기가 저장한 원문(`raw_log`)을 별도 프로세스인 **파서**(`python -m parser`)가 읽어 공통 형식의 이벤트(`normalized_event`)로 바꾸고, 웹이 원본·이벤트·파싱 결과를 조회한다. 탐지(영역 5)는 이 이벤트를 읽는다. 보안 점검을 거쳐 **위조 방지**(규칙 대상 제한, 시각 보정, 자체 이벤트의 원천을 DB로), **비용 상한**, **원문 열람 권한 분리**가 들어갔다(3.10).

### 3.1 개요와 기능정의서 매핑

| 기능정의서 No | 기능 | 구현 위치 |
|---|---|---|
| 55–63 | 원본 로그 검색(기간·수집 대상·로그 유형), 상세(원문, 수집 시각·대상) | `GET /api/logs/raw`, `/raw/<id>` |
| 64–73 | 정규화 이벤트 목록·검색(유형, 출발지 IP, 위험 등급), 상세(필드, 원본과 비교) | `GET /api/logs/events`, `/events/<id>` |
| 74–76 | 로그 형식 분석·유형 자동 식별 | 파서의 규칙 선택(`engine.parse`, `program_pattern`, `match_pattern`) |
| 77–78 | IP·사용자·시간·이벤트 필드 추출 | `parse_rule.extract_pattern`, `field_mapping` |
| 79–80 | 파싱 실패 로그 조회(사유, 원문) | `GET /api/logs/parse-failures` |
| 81–83 | 공통 형식 변환, 필드 표준화, DB 저장 | `parser/__main__.py`, `normalized_event` |
| 84–85 | 변환 결과 조회 | `GET /api/logs/parse-results` |

명세 외 추가: 재파싱, 원문 키워드 검색, 파서 상태 표시, SIEM 자체 이벤트(DB 감시), 반복 메시지 펼치기, 원문 열람 권한(VIEWER 마스킹), 규칙 목록·이벤트 유형·대상 목록 조회.

### 3.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `parser/__main__.py` | 파서 프로세스. 큐에서 가져와 처리, 의심 행 1건 처리, 반복 펼치기, heartbeat, 종료 처리 |
| `parser/engine.py` | 순수 함수(DB 없음): Syslog 헤더 분리, 규칙 적용(program 대상 제한), 시각 해석·보정, 필드 검증 |
| `parser/selfwatch.py` | SIEM 자체 이벤트(`siren_*`): `login_history`·`admin_audit_log`를 읽어 이벤트로 만든다(DB 감시) |
| `database/08_parse.sql` | `parse_rule`(TB_10, `program_pattern` 포함), `parse_result`(TB_12), `parse_cursor`, 이벤트 유형 시드, 기본 규칙 23개, 탐지 규칙 1개, 설정값, `ensure_partitions` 확장 (여러 번 실행해도 안전) |
| `routes/logs.py` | `/api/logs/*` 조회 API, 재파싱, 원문 열람 권한 |
| `routes/collect_target.py` | 내부 수집 대상(자체 이벤트용) 숨김·변경 금지 |
| `routes/collect.py` | `service_state()`(수집기·파서 공용), `page_args()`(페이지 상한) |
| `services/selflog.py` | SIEM 자체 기록(syslog 사본): 비동기 큐 |
| `database/db.py` | `Connection` 서브클래스: 커밋 뒤에만 자체 기록을 보내는 `after_commit` |
| `services/common.py`, `services/auth.py` | `audit()`와 인증 이벤트에서 자체 기록 호출 |
| `services/threats.py`, `services/detect.py` | 영역 5 코드. 시각 위조 대응(`# 보안점검 H2`)이 들어 있다(3.6) |
| `config.py`, `.env.example` | 파서·조회·자체 기록 환경변수 |
| `tests/test_parse_*.py`, `test_logs_api*.py`, `test_selflog*.py`, `test_detect_h2.py` | 파서·조회·자체 기록 테스트 |

프로그램 이름이 `parser`라서 Python 3.9 이하에서는 표준 라이브러리의 `parser` 모듈과 이름이 겹친다(3.10에서 제거). 개발 VM은 3.10이다.

#### 프론트 (`frontend/src/pages/`)

| 파일 | 역할 |
|---|---|
| `LogsPage.jsx` | 탭 4개(원본 로그 / 정규화 이벤트 / 파싱 실패 / 변환 결과). 상세는 목록 행 선택. 파싱 실패 탭에서 재파싱(ADMIN·ANALYST만 버튼 표시). 원문을 볼 수 없는 역할에는 마스킹 안내 |

### 3.3 파서 구조

```mermaid
flowchart LR
    R[("raw_log<br/>parse_status = PENDING")] -- "FOR UPDATE SKIP LOCKED<br/>received_at 순 500건" --> P["파서 배치<br/>(한 트랜잭션)"]
    RULES[("parse_rule<br/>(활성, priority 순)")] --> P
    P -- "행마다 SAVEPOINT" --> E["engine.parse()<br/>헤더 분리 → program 대상 규칙 → 본문 매칭"]
    E -- "성공 (반복이면 N건)" --> N[("normalized_event")]
    E -- "성공/실패 기록" --> PR[("parse_result")]
    E -- "SUCCESS / FAIL" --> R
    LH[("login_history<br/>admin_audit_log")] -- "커서 이후만" --> SW["selfwatch<br/>(DB 감시)"] -- "siren_* 이벤트" --> N
    P -. "10초마다" .-> S[("service_status<br/>PARSER")]
    W["웹 재파싱"] -- "FAIL → PENDING" --> R
```

- **큐는 `raw_log.parse_status`다.** 수집기는 `PENDING`으로 저장하고, 파서가 `SUCCESS`/`FAIL`로 바꾼다. 별도 메시지 큐가 없다. 부분 인덱스 `ix_raw_log_pending`(`received_at`, `WHERE parse_status = 'PENDING'`)이 가져오기를 빠르게 한다.
- **주 루프**: ① `selfwatch.run()`(자체 이벤트, 3.9) ② `run_batch()`(원문 파싱)를 반복한다. 가져올 행이 배치 크기보다 적으면 `PARSE_POLL_SEC`(1초) 쉰다. 한쪽이 예외로 실패해도 다른 쪽은 계속한다.
- **가져오기**: `PENDING`을 `received_at` 순으로 `PARSE_BATCH_SIZE`(500)건 `FOR UPDATE OF r SKIP LOCKED`. 같은 쿼리에서 `collect_job`을 LEFT JOIN해 `from_upload`(수집 방식이 `FILE_UPLOAD`인지)를 함께 가져온다. 파서를 둘 이상 띄워도 같은 행을 서로 건너뛰므로 겹치지 않는다.
- **트랜잭션**: 정상 배치는 한 트랜잭션이다(`connect()` 블록을 정상 종료하면 COMMIT, 예외면 ROLLBACK하고 행은 `PENDING`으로 남는다). **행마다 SAVEPOINT**(`conn.transaction()`)로 격리한다.
- **한 건의 처리**:
  - 성공: `normalized_event` INSERT(반복 메시지면 N건, 3.4) + `parse_result`(SUCCESS) + `raw_log.parse_status='SUCCESS'`
  - 규칙에 의한 실패(`ParseFail`): `parse_result`(FAIL, 사유) + `parse_status='FAIL'`
  - 예기치 않은 예외: 그 행의 SAVEPOINT를 되돌리고 `PARSER_ERROR`로 FAIL 기록(`errors_recent`에 집계)
- **무한 재처리 방지(의심 행 1건 처리)**: 파서가 처리 도중 죽으면 같은 행이 다시 `PENDING`으로 잡혀 계속 죽을 수 있다(원문 한 줄 때문에 파서가 영원히 못 일어나는 문제). 그래서 **의심 행**은 따로 처리한다.
  - 의심 행 = 기동 직후 첫 배치의 행 전부, 배치가 예외로 실패한 다음 배치의 행 전부, 그리고 "처리 중단" 표시가 남은 행.
  - 의심 행은 **1건씩 별도 트랜잭션**으로 처리한다. 처리 **전에** `parse_result`에 FAIL `PARSER_ERROR: 처리 중단 (파서가 처리 도중 종료됨)` 표시를 **별도로 커밋**하고, 처리가 끝나면 그 행을 결과로 고친다. 중간에 죽으면 표시만 남아 다음에도 의심 행이 된다.
  - 마지막 정상 종료 회차 이후의 표시가 `PARSE_MAX_INFLIGHT_RETRY`(3)를 넘으면 **처리하지 않고** FAIL `PARSER_ERROR: 반복 처리 실패`로 건너뛴다. 범인 1건만 걸러지고 나머지는 계속 처리된다. 재파싱하면 표시 수가 0부터 다시 센다.
- **회차(`attempt_no`)**: 그 원본의 `parse_result`에서 `max(attempt_no) + 1`. 재파싱하면 이전 `parse_result`는 남고 행이 늘어난다.
- **규칙 읽기**: `parse.rule_refresh_sec`(30초)마다 활성 규칙과 이벤트 유형을 다시 읽고 정규식을 컴파일한다. 컴파일 실패 규칙은 건너뛰고 로그에 남긴다.
- **집계**: `processed/success/fail/generic/errors` 카운터는 **커밋된 뒤에만** 더한다.
- **종료**: `SIGINT`/`SIGTERM` 후 현재 배치를 마치고 `service_status`를 `DOWN`으로 기록한다. 파일 권한은 `umask 077`.
- **heartbeat**(`PARSER` 행, `parse.heartbeat_sec`마다): 상태 `UP`/`DEGRADED`(직전 주기에 오류)/`DOWN`, `message` JSON:

```json
{ "processed_total": 1884, "success_total": 1884, "fail_total": 0, "generic_total": 1468, "errors_recent": 0 }
```

화면은 `GET /api/logs/parser/status`의 `alive`(마지막 heartbeat가 `parse.heartbeat_stale_sec` 이내)로 "정상/중지"를 표시한다.

### 3.4 규칙 적용 방식

`engine.parse(raw, received_at, rules, event_types, tz, skew_warn_sec, match_max, trust_time)`가 원문 1건을 이벤트 dict로 만들거나 `ParseFail`을 던진다.

1. **Syslog 헤더 분리**(`split_header`): RFC 5424 먼저, 없으면 RFC 3164(`<PRI>`는 생략 가능)로 **헤더와 본문**을 나눈다. 얻는 값: `pri`, `time`, `host`, `program`, `pid`(5424는 `msgid`도).
2. **대상 규칙 제한(H1, 위조 방지)**: 규칙마다 `program_pattern`(헤더 program에 `fullmatch`하는 정규식)이 있다.
   - **헤더가 있으면** `program`이 `program_pattern`에 `fullmatch`하는 규칙만 **헤더 뒤 본문**에 적용한다.
   - **헤더가 없으면**(업로드 파일 등) `program_pattern`이 NULL인 규칙만 원문 전체에 적용한다.
   - category가 `SIEM_AUDIT`인 규칙은 시도하지 않는다(3.9).
   - 이전 방식(원문 전체에서 `re.search`)은 웹 로그의 User-Agent 같은 곳에 `sshd … Failed password`를 넣어 **이벤트를 위조할 수 있었다**(재현됨). 이제 본문의 **시작**에 고정(`re.match`)하고 program이 맞아야 한다.
3. **규칙 선택**: 대상 규칙을 `priority` 오름차순으로 `match_pattern`을 본문 앞 `PARSE_MATCH_MAX_BYTES`(2048)글자 안에서 `re.match`해 **처음 맞은 규칙 하나만** 쓴다. 없으면 `NO_MATCHING_RULE`.
4. **필드 추출**: 그 규칙의 `extract_pattern`을 같은 방식(본문 시작 고정)으로 적용하고 named group을 필드로 쓴다. 안 맞으면 `MISSING_FIELD`. 값이 빈 문자열이나 `-`인 group은 없는 것으로 본다.
5. **`field_mapping`**(JSON): `{"group": "표준컬럼"}`. 표준 컬럼은 `source_ip`, `dest_ip`, `dest_port`, `user_account`, `host_name`뿐이다(그 밖이면 규칙 컴파일 오류로 규칙을 건너뜀). 매핑되지 않은 group은 `extra`. `host_name`은 매핑이 없으면 헤더 호스트. `program`, `pid`도 `extra`에 들어간다.
   - IP 컬럼은 `ipaddress`로 검증하고 IPv4-mapped IPv6는 IPv4로 바꾼다. 형식 오류면 NULL, 원값은 `extra[group]`.
   - `dest_port`는 0~65535 정수여야 하고 아니면 NULL + `extra`.
   - `user_account`·`host_name`은 100자로 자르고, 잘렸으면 `extra.user_truncated`/`host_truncated = true`를 남긴다(규칙은 아이디를 256자까지 추출).
6. **지시어**(`field_mapping`의 `_`로 시작하는 키):
   - `"_kv": "<group>"`: 그 group을 `key=value` 목록으로 풀어 필드로 추가한다(최대 64쌍, 값 4096자). 같은 이름의 group이 이미 있으면 group이 우선. **kv 안의 `time=`은 시각에 쓰지 않는다**(시각은 `time` group이나 헤더에서만).
   - `"_event_type": "siren_{event}"`: 이벤트 유형이 고정(`event_type_code`가 NULL)이 아닌 규칙의 유형을 만든다. 현재 이 지시어를 쓰는 규칙 80(`SIEM_AUDIT`)은 비활성이다(3.9).
7. **이벤트 유형 확인**: 결정된 `event_type_code`가 `event_type`에 없으면 `BAD_EVENT_TYPE`. **`log_type_code`는 수집 대상의 유형이 아니라 이벤트 유형(`event_type.log_type_code`)을 따른다.**
8. **발생 시각**: group `time`(없으면 헤더 시각). 해석·보정은 3.6. 실패하면 `TIME_FORMAT`.
9. **반복 메시지(Q14)**: rsyslog의 `message repeated N times: [ Failed ...]`는 사건이 N번 일어났다는 뜻이다. extract group `repeat`(숫자)가 있으면 **이벤트를 N건**으로 펼친다(상한 `parse.repeat_expand_max` 10, 넘으면 모든 이벤트에 `extra.repeat_truncated`). 각 이벤트에 `extra.repeat`(N), `repeat_index`(1부터). **extract_pattern의 `repeat` group에서 온 값만** 펼친다(kv 등에서 온 `repeat`는 문자열로만 남아 펼치지 않음, 1패킷 증폭 방지). 이전에는 반복 한 줄을 1건으로 세어 SSH 실패를 덜 셌고(이 VM에서 20 → 22건으로 바로잡힘), 송신 서버 rsyslog에 `$RepeatedMsgReduction off`를 권장한다.
10. 결과 `normalized_json`(공통 형식 전체 문서):

```json
{ "event_time": "2026-11-29T13:10:01.000Z", "event_type": "ssh_auth_failed", "log_type": "AUTH",
  "rule": { "id": 1, "name": "sshd 인증 실패 (Failed password)" },
  "source_ip": "203.0.113.47", "dest_ip": null, "dest_port": null, "user_account": "admin", "host_name": "web-01",
  "extra": { "auth_method": "password", "invalid_user": "invalid user", "src_port": "52211", "program": "sshd", "pid": "2211" },
  "syslog": { "pri": "38", "host": "web-01", "program": "sshd", "pid": "2211" },
  "raw": { "raw_log_id": 101, "received_at": "...", "target_id": 3, "sender_ip": "127.0.0.1" } }
```

`normalized_event`의 `severity`는 파서가 넣지 않는다(NULL). 탐지(영역 5)가 위협 이벤트를 만들 때 채운다. `raw_log_id` + `raw_received_at`이 원본을 가리킨다(파티션 키 때문에 두 값이 함께 필요).

**정규식 비용 상한(M2)**: 규칙 정규식은 (1) 본문 **시작 고정**, (2) 가변 길이에 `{0,N}` **상한**, (3) 본문 앞 `PARSE_MATCH_MAX_BYTES`(2048)글자만 대 본다. 최악의 입력 처리 시간이 382ms에서 2.4ms로 줄었다. sudo 규칙은 선형 패턴이라 실패 줄이 `sudo_exec`로 잘못 분류되지 않는다.

**기본 규칙이 마지막을 받는다**(Q2): `priority 32000`의 `Syslog 기본 (헤더만)` 규칙(program 길이 0~128)은 Syslog 헤더가 있는 모든 로그에 맞아 `syslog_generic`(INFO, `attack_type` 없음 = 공격 통계 제외)이 된다. 따라서 **Syslog 형식이 아닐 때만**(헤더가 없고 `program_pattern`이 NULL인 규칙에도 안 맞을 때) `NO_MATCHING_RULE`로 실패한다. 근거: 조사할 때 모든 로그를 검색할 수 있어야 한다.

**규칙 관리 화면은 없다**(Q3). 규칙은 `08_parse.sql` 시드로만 넣고 화면(`/api/logs/rules`)은 조회만 한다. 08을 다시 실행하면 **같은 이름의 규칙 내용이 덮어써진다**(`is_active`만 유지). 규칙 관리 화면은 영역 8 후보다.

### 3.5 이벤트 유형과 기본 규칙

#### 이벤트 유형(`event_type`, TB_11)

08이 새로 넣거나 보완하는 유형(기본 등급은 `default_severity`, 탐지 규칙에 걸리지 않은 이벤트의 등급):

| 코드 | 이름 | 로그 유형 | 공격 유형 | MITRE | 기본 등급 |
|---|---|---|---|---|---|
| `ssh_invalid_user` | SSH 없는 계정 접근 | AUTH | - | - | INFO |
| `pam_auth_failure` | PAM 인증 실패 | AUTH | - | - | INFO |
| `fw_blocked` | 방화벽 차단 | NETWORK | 네트워크 차단 | - | LOW |
| `password_changed` | 비밀번호 변경 | SYSTEM | 계정 조작 | T1098 | LOW |
| `group_changed` | 그룹 변경 | SYSTEM | 계정 권한 변경 | T1098 | MEDIUM |
| `http_access` | HTTP 접근 | WEB | - | - | INFO |
| `syslog_generic` | 일반 Syslog | SYSTEM | - | - | INFO |
| `siren_login_success` | SIEM 로그인 성공 | AUTH | - | - | INFO |
| `siren_login_failed` | SIEM 로그인 실패 | AUTH | SIEM 반복 인증 시도 | T1110 | LOW |
| `siren_account_locked` | SIEM 계정 잠금 | AUTH | SIEM 반복 인증 시도 | T1110 | MEDIUM |
| `siren_logout` | SIEM 로그아웃 | AUTH | - | - | INFO |
| `siren_admin_action` | SIEM 관리자 작업 | AUTH | - | - | INFO |

기존(04) 유형은 비어 있는 값만 채운다(화면에서 바꾼 값은 유지): `ssh_auth_failed`(SSH 반복 인증 시도, T1110, LOW), `ssh_login_success`(T1078, INFO), `sudo_exec`(권한 상승, T1548.003, LOW), `user_created`(계정 생성, T1136, MEDIUM), `user_deleted`(계정 삭제, T1531, MEDIUM), `usermod`(계정 권한 변경, T1098, MEDIUM), `auditd_stopped`(감사 기능 무력화, T1562.001, HIGH), `audit_rule_changed`(T1562.001, MEDIUM), `http_403`(웹 경로 탐색, T1595.003, LOW).

**SSH 시도 1번 = 이벤트 1건**(Q10): `Failed …` 줄만 `ssh_auth_failed`이고, 실제 sshd가 이어서 남기는 `Invalid user …`는 `ssh_invalid_user`, PAM 줄은 `pam_auth_failure`(둘 다 INFO)다. 한 번의 시도가 세 줄로 남아도 반복 행위 탐지의 횟수가 3배가 되지 않는다. (반대로 `message repeated N times`는 사건 N번이므로 N건, 3.4의 9번.)

#### 기본 규칙(`parse_rule`, TB_10) 23개

`priority`가 작을수록 먼저 시도한다. `program_pattern`은 헤더 program에 `fullmatch`하며 **NULL은 헤더 없는 원문(업로드) 전용**이다. Ubuntu와 RHEL 계열 문구를 모두 다룬다.

| 우선순위 | 규칙 이름 | 이벤트 유형 | program_pattern | 비고 |
|---|---|---|---|---|
| 10 | sshd 인증 실패 (Failed password) | `ssh_auth_failed` | `sshd(?:-session)?` | `Failed password/publickey/none/keyboard-interactive`, `message repeated N times` 포함 |
| 11 | sshd 존재하지 않는 사용자 (Invalid user) | `ssh_invalid_user` | `sshd(?:-session)?` | |
| 12 | sshd PAM 인증 실패 | `pam_auth_failure` | `sshd(?:-session)?` | `pam_unix`·`pam_sss` |
| 20 | sshd 로그인 성공 (Accepted) | `ssh_login_success` | `sshd(?:-session)?` | |
| 30 | sudo 명령 실행 | `sudo_exec` | `sudo` | `COMMAND`, `USER`는 `extra` |
| 40 | useradd 사용자 생성 | `user_created` | `useradd` | |
| 41 | userdel 사용자 삭제 | `user_deleted` | `userdel` | |
| 42 | usermod 그룹 변경 | `group_changed` | `usermod` | |
| 43 | usermod 사용자 변경 | `usermod` | `usermod` | change/lock/unlock |
| 44 | groupadd·groupdel·groupmod | `group_changed` | `groupadd\|groupdel\|groupmod` | |
| 45 | gpasswd 그룹 구성원 변경 | `group_changed` | `gpasswd` | |
| 46 | passwd 비밀번호 변경 | `password_changed` | `passwd\|chpasswd` | |
| 50 | auditd 서비스 중지 | `auditd_stopped` | `auditd\|audit\|systemd` | 헤더 시각 |
| 51 | audit 규칙 변경 (auditd 원문) | `audit_rule_changed` | NULL(업로드 전용) | 시각 형식 `EPOCH` |
| 52 | audit 규칙 변경 (Syslog 전달) | `audit_rule_changed` | `auditd\|audit\|auditctl\|kernel` | 헤더 시각 |
| 53 | auditd 서비스 중지 (auditd 원문) | `auditd_stopped` | NULL(업로드 전용) | `EPOCH` |
| 60 | 방화벽 차단 (UFW·firewalld·iptables) | `fw_blocked` | `kernel` | `SRC`→source_ip, `DST`→dest_ip, `DPT`→dest_port |
| 70 | 웹 접근 403 (Nginx·Apache) | `http_403` | `nginx\|apache2?\|httpd` | 시각 `%d/%b/%Y:%H:%M:%S %z` |
| 71 | 웹 접근 (Nginx·Apache) | `http_access` | `nginx\|apache2?\|httpd` | 403 외 상태 |
| 72 | 웹 접근 403 (업로드 원문) | `http_403` | NULL(업로드 전용) | |
| 73 | 웹 접근 (업로드 원문) | `http_access` | NULL(업로드 전용) | |
| 80 | SIEM 자체 기록 (siren) | (원문에서) `siren_{event}` | `siren` | **비활성·무시**(category `SIEM_AUDIT`, 3.9) |
| 32000 | Syslog 기본 (헤더만) | `syslog_generic` | `.{0,128}` | 마지막 안전망 |

웹 접근 로그를 syslog로 보낼 때는 program 이름이 `nginx`/`apache2`/`httpd`여야 규칙에 맞는다. 파일로 올린 접근 로그는 72·73(program NULL)이 받는다.

일반 로그가 대부분이라는 점에 유의한다. 실제 VM 로그 1,884건 중 1,468건이 `syslog_generic`이다(3.12).

#### 탐지 규칙 시드

08은 영역 5의 `detection_rule`에 `SIEM 로그인 반복 실패`를 넣는다(같은 이름이 있으면 넣지 않음): 방식 `THRESHOLD`, 로그 유형 AUTH, 이벤트 유형 `siren_login_failed`, 출발지 IP별, 5분(300초) 안에 10회, 등급 HIGH, 억제 600초, T1110.

### 3.6 시각 처리 (Q4, Q12)

| 원문 | 처리 |
|---|---|
| ISO 8601(`2026-11-29T22:10:01+09:00`, `Z`) | 오프셋을 그대로 사용. 소수 초는 6자리까지. 오프셋이 없으면 `parse.default_timezone`으로 간주 |
| RFC 3164(`Nov 29 22:10:01`, 연도·시간대 없음) | `parse.default_timezone`(기본 `Asia/Seoul`)으로 보고, **연도는 수신 시각 기준 전년·올해·다음 해 후보 중 수신 시각과 가장 가까운 것**으로 추론한다. 단 수신 시각보다 하루를 넘게 미래인 후보는 뺀다(11월에 도착한 1월 로그가 다음 해가 되지 않게). 연말 경계(수신 12-31 23:59, 원문 `Jan  1 00:00:30`)는 다음 해가 된다. 그 해에 없는 날짜(윤일 등)인 후보는 제외, 모두 안 되면 `TIME_FORMAT` |
| `time_format`이 지정된 규칙 | 그 형식으로 해석(연도가 없으면 3164와 같이 추론) |
| `EPOCH` | 유닉스 초(실수) |
| 형식이 없고 웹 접근 시각 형태 | `%d/%b/%Y:%H:%M:%S %z` 자동 판별 |

- 저장은 UTC(`event_time`)다. 화면은 KST로 표시한다.
- **시각 위조 방지(Q12, H2)**: 원문 시각은 보낸 사람이 마음대로 쓸 수 있다(2099년으로 위조하면 그 IP의 탐지가 영구히 꺼질 수 있었다). 그래서 `|발생 - 수신| > parse.clock_skew_warn_sec`(300초)이면 **`event_time`을 수신 시각으로 바꾸고** 원문 시각은 `extra.claimed_time`에, 차이는 `extra.time_skew_sec`(초)에 남긴다. **파일 업로드(`from_upload`)는 예외**로 원문 시각을 그대로 쓴다(과거 로그 분석이 목적이므로).
- **탐지 쪽 방어**(영역 5 코드): `services/threats.py`의 위협 억제 판단이 `LEAST(last_event_time, detected_at)`를 쓰고, `services/detect.py`는 배치 내 억제 시각을 `min(event_time, now)`로 묶는다. 미래 시각 이벤트가 있어도 그 시각 이후를 덮은 것으로 치지 않는다.
- 시각이 없거나 해석할 수 없는 값은 `TIME_FORMAT` 실패(`알 수 없는 시각 형식: ...`).
- 장비의 시간대가 `parse.default_timezone`과 다르면 RFC 3164 시각이 어긋난다(차이가 임계를 넘으면 위 규칙으로 수신 시각을 쓰고 `claimed_time`이 남는다).

### 3.7 파싱 실패와 재파싱 (Q5)

`parse_result.fail_reason`은 `코드: 설명`(200자 이내) 형식이다. 코드는 앞부분(`^[A-Z][A-Z0-9_]*`)으로 필터한다.

| 코드 | 의미 |
|---|---|
| `NO_MATCHING_RULE` | 대상 규칙 중 맞는 것이 없음(Syslog 형식도 아님). `parse_rule_id`는 NULL |
| `MISSING_FIELD` | `extract_pattern`이 맞지 않음, 또는 `_event_type` 템플릿에 필요한 필드가 없음 |
| `TIME_FORMAT` | 발생 시각 없음/해석 불가 |
| `BAD_EVENT_TYPE` | 결정된 이벤트 유형이 `event_type`에 없음 |
| `PARSER_ERROR` | 파서의 예기치 않은 예외(`예외이름: 메시지`), 또는 `처리 중단`(처리 도중 파서가 종료된 표시), `반복 처리 실패`(표시가 `PARSE_MAX_INFLIGHT_RETRY` 초과) |

**재파싱**(`POST /api/logs/reparse`):
- 대상은 `parse_status = 'FAIL'`인 원본뿐이다. 웹은 상태를 `FAIL → PENDING`으로 되돌리기만 하고, 파서가 다음 주기에 `attempt_no + 1`로 다시 처리한다. 이전 `parse_result`는 남는다.
- **성공한 건은 다시 파싱하지 않는다.** 규칙을 고쳐도 이미 만들어진 이벤트는 그대로다. 다시 만들면 이벤트가 중복되고, 이미 이벤트에 연결된 탐지(위협 이벤트)의 참조가 꼬인다.
- 한 번에 `parse.retry_max_rows`(10,000)건 이하. 넘으면 400.
- ADMIN·ANALYST만(`require_writable`, VIEWER는 403). 감사 로그 `REPARSE`(메뉴 `로그 조회 · 파싱`, 건수와 조건 기록).

### 3.8 API 명세 (`/api/logs/*`)

모두 로그인 필요. **원문 열람 권한**(3.8.1)에 따라 응답이 달라진다. 재파싱은 ADMIN·ANALYST.

**공통 조회 규칙**
- 기간 `from`, `to`는 **필수**(`YYYY-MM-DD`는 KST 날짜이고 종료일 당일 포함, 또는 시간대가 있는 ISO 일시). 최대 기간은 `ui.raw_search_max_days`(7일). 누락·형식 오류·시작≥종료·최대 기간 초과는 400.
- 목록은 항상 파티션 키(`received_at`, `event_time`, `created_at`) 범위 조건을 넣어 월 파티션 프루닝이 되게 한다.
- `page`(0부터), `size`(기본 50, 1~200). **`page × size`가 1,000,000을 넘으면 400**(`페이지 범위를 벗어났습니다. 조건을 좁혀 주세요.`, 큰 OFFSET으로 DB를 오래 훑는 요청 차단. 수집 이력 API도 같은 `page_args`).
- **쿼리 시간 상한**: 원본·이벤트 목록 쿼리는 `LOGS_QUERY_TIMEOUT_MS`(5000ms)를 넘으면 취소되고 400(`검색 시간이 초과되었습니다. 기간을 줄이거나 조건을 추가하세요`).
- 응답은 `{content, total, page, size, max_days, ...}`. 시각은 UTC ISO. 상세 조회 키가 되는 값(`received_at`, `event_time`)은 **마이크로초**까지이며, 상세 요청에 그 값을 그대로 넘겨야 한다.

| 메서드 | 경로 | 용도 |
|---|---|---|
| GET | `/api/logs/raw` | 원본 로그 검색 (No 56–60) |
| GET | `/api/logs/raw/<raw_log_id>?received_at=` | 원본 상세 (No 61–63) |
| GET | `/api/logs/events` | 정규화 이벤트 목록·검색 (No 64–70) |
| GET | `/api/logs/events/<event_id>?event_time=` | 이벤트 상세·원본 비교 (No 71–73) |
| GET | `/api/logs/parse-failures` | 파싱 실패 목록 (No 79–80) |
| POST | `/api/logs/reparse` | 재파싱 요청 |
| GET | `/api/logs/parse-results` | 변환 결과(성공·실패, 규칙별) (No 84–85) |
| GET | `/api/logs/rules` | 파싱 규칙 목록(조회 전용) |
| GET | `/api/logs/targets` | 로그 조회 대상 필터용 수집 대상 목록(내부 대상 포함) |
| GET | `/api/logs/event-types` | 이벤트 유형 목록 |
| GET | `/api/logs/parser/status` | 파서 상태 |

#### 3.8.1 원문 열람 권한 (Q15)

원문에는 아이디 칸에 잘못 친 비밀번호(`Invalid user <비밀번호>`)나 URL 토큰이 들어 있을 수 있다. **ADMIN·ANALYST만** 원문과 그 파생 값을 본다(`can_see_raw`, 사용자를 알 수 없어도 숨김: fail-closed). VIEWER는 다음이 숨겨진다.

| 대상 | VIEWER 응답 |
|---|---|
| 원본 목록의 `message`, 원본 상세의 `raw_message`, 파싱 실패·변환 결과 목록의 `message` | `null` + `masked: true` |
| 이벤트 상세의 `raw`, `normalized_json` | `null` + `masked: true` |
| 이벤트의 `extra` | 허용 키만: `program`, `pid`, `repeat`, `repeat_index`, `repeat_truncated`, `time_skew_sec`, `claimed_time`, `action`, `menu`, `reason`. 나머지가 있으면 `extra_masked: true`. **새 키는 기본으로 숨겨진다** |
| 이벤트 유형 `ssh_invalid_user`, `ssh_auth_failed`, `pam_auth_failure`, `siren_login_failed`, `siren_account_locked`의 `user_account` | `null` + `user_masked: true`(성공 로그인은 실제 계정이라 보임) |
| 원본 검색 `q` 파라미터 | 403 `원문 검색은 분석가 이상만 사용할 수 있습니다` |
| 이벤트 검색 `user` 파라미터 | 403 `사용자 계정 검색은 분석가 이상만 사용할 수 있습니다` (필터 결과 유무로 가린 값을 추측하지 못하게) |
| 규칙 목록의 `match_pattern`, `extract_pattern`, `time_format` | 빠짐(이름·유형·우선순위만) |

#### GET /api/logs/raw

추가 쿼리: `target_id`, `log_type`, `parse_status`(`PENDING`/`SUCCESS`/`FAIL`, 아니면 400), `q`(원문 키워드, ADMIN·ANALYST만).

- `q`는 `ILIKE '%q%'`이고 `\ % _`를 이스케이프해 **글자 그대로** 찾는다.
- 결과 전체는 `RAW_SEARCH_MAX_ROWS`(1,000건)까지만 센다. 넘으면 `capped: true`. 집계 `total`도 이 상한까지다.

```json
{ "content": [ { "raw_log_id": 101, "received_at": "2026-11-29T13:10:01.123456Z", "target_id": 3, "target_name": "local-auth",
                 "log_type_code": "AUTH", "sender_ip": "127.0.0.1", "parse_status": "SUCCESS",
                 "message": "<38>Nov 29 22:10:01 web-01 sshd[2211]: Failed password ...", "truncated": false, "masked": false } ],
  "total": 1, "page": 0, "size": 50, "capped": false, "max_rows": 1000, "max_days": 7 }
```

`message`는 앞 300자(목록 표시용). 전체 원문은 상세에서 본다.

#### GET /api/logs/raw/<raw_log_id>?received_at=

`received_at`은 목록 응답의 값. 응답: 원본(전체 `raw_message`, `target_ip`, `job_id` 등) + `parse_results`(회차별 상태·사유·규칙 이름) + `events`(그 원본에서 나온 이벤트의 `event_id`, `event_time`) + `masked`. 없으면 404, `received_at` 형식 오류는 400.

#### GET /api/logs/events

추가 쿼리: `event_type`, `log_type`, `user`(`user_account` 정확 일치, ADMIN·ANALYST만), `source_ip`(IP 형식 아니면 400), `severity`(`CRITICAL/HIGH/MEDIUM/LOW/INFO`, 아니면 400. 등급이 부여된 이벤트만 대상), `target_id`. 최신순. 전체 결과는 원본 검색과 같은 `RAW_SEARCH_MAX_ROWS` 상한을 쓰며 `capped`, `max_rows`가 응답에 있다. 각 행: 표준 필드, `event_type_name`, `attack_type`, `severity`, `extra`.

#### GET /api/logs/events/<event_id>?event_time=

이벤트 + `normalized_json`, `created_at`, `raw`(`raw_message`, `sender_ip`, `parse_status`; 원본이 보관 기간 경과로 삭제됐거나 마스킹이면 null), `rule_name`, `parse_rule_id`(마지막 성공 회차의 규칙; 자체 이벤트는 규칙 없음). 화면은 원문과 정규화 필드를 나란히 보여 준다(No 73).

#### GET /api/logs/parse-failures

각 원본의 **최신 회차가 FAIL**이고 `parse_status`가 `SUCCESS`가 아닌 것(`FAIL`, 또는 재파싱 대기 중인 `PENDING`). 추가 쿼리: `target_id`, `fail_reason`(코드, 형식이 틀리면 400). 응답에 `reasons`(`[{code, n}]`, 필터 선택지)가 포함된다.

#### POST /api/logs/reparse

두 가지 본문:

```json
{ "items": [ { "raw_log_id": 101, "received_at": "2026-11-29T13:10:01.123456Z" } ] }
```
```json
{ "from": "2026-11-29", "to": "2026-11-29", "target_id": 3, "fail_reason": "TIME_FORMAT" }
```

응답 200 `{"requested": N}`(실제로 `PENDING`으로 바뀐 건수). 400: 본문 형식 오류, 항목 없음, `retry_max_rows` 초과. 403: VIEWER.

#### GET /api/logs/parse-results

추가 쿼리: `status`(`SUCCESS`/`FAIL`), `rule_id`. 응답에 `summary`(기간 내 `success`, `fail`, 규칙별 `by_rule`)가 포함된다.

#### GET /api/logs/rules, /targets, /event-types, /parser/status

규칙은 3.8.1 참고(VIEWER는 정규식 제외). `/targets`는 수집 대상 화면에서 숨기는 **내부 대상**(3.9)도 포함한다(로그 조회 필터에서 자체 이벤트를 고를 수 있게). 파서 상태: `{ "parser": { "status", "last_heartbeat_at", "alive", "message" }, "stale_sec": 30 }`.

#### 상태코드 요약

| 코드 | 의미 |
|---|---|
| 200 | 성공 |
| 400 | 기간 누락·형식·초과, 필터 값 오류, 페이지 범위 초과, 쿼리 시간 초과, 재파싱 본문·상한 오류 |
| 401 | 로그인 필요 |
| 403 | 재파싱·원문 검색·사용자 검색에 권한 없는 역할(VIEWER) |
| 404 | 없는 원본·이벤트(상세) |

### 3.9 SIEM 자체 이벤트 (Q6 → Q16)

SIEM 자신의 보안 사건(로그인, 잠금, 관리자 작업)도 탐지 대상이 되게 한다. **원천은 DB**다.

**이전 설계(syslog 경유)의 문제**: 웹이 `siren: event=...`를 로컬 syslog로 남기고 파서가 그 줄을 `siren_*` 이벤트로 만들게 했더니, **누구나**(수집기 포트 `127.0.0.1:5514`로 직접 보내는 것 포함) 같은 줄을 보내 가짜 "SIEM 로그인 성공/실패"를 만들 수 있었다. 루프백 송신지 제한과 rsyslog 필터를 모두 우회할 수 있었다.

**현재(Q16 a)**: 파서의 DB 감시(`parser/selfwatch.py`)가 웹이 같은 트랜잭션으로 남기는 `login_history`·`admin_audit_log`의 **새 행**을 읽어 이벤트를 만든다. 사용자가 위조할 수 없는 서버 쪽 기록이 원천이다.

- **커서**: `parse_cursor(name, last_id)`(출처 테이블별). 커서 읽기(`FOR UPDATE`), 이벤트 쓰기, 커서 갱신이 **한 트랜잭션**이다. **처음 시작할 때는 현재 최대 ID부터**(소급하지 않음. 예전 syslog 경로로 이미 만든 이벤트와 중복되지 않게). 커밋 순서가 ID 순서와 다를 수 있어 `created_at`이 `parse.self_watch_lag_sec`(5초) 지난 행만 읽는다.
- **주기**: 파서 주 루프에서 매번 두 출처를 한 번씩 읽는다. 로그인 실패가 이벤트로 보이기까지 약 10초 안팎(운영 VM 확인).
- **매핑**(`events_for`):

| 출처 | 행 | 이벤트 | 비고 |
|---|---|---|---|
| `login_history` | `SUCCESS` | `siren_login_success` | `role` |
| | `FAIL` | `siren_login_failed` | `reason`(BAD_PASSWORD, NO_USER, INACTIVE) |
| | `LOCKED` | `siren_login_failed`(`reason=LOCKED`) | 그 아이디의 **직전 행이 LOCKED가 아니면** `siren_account_locked`도 추가 |
| | `LOGOUT` | `siren_logout` | `reason` |
| | `EXPIRED` | (만들지 않음) | |
| `admin_audit_log` | `LOCK` 외 모든 action | `siren_admin_action` | `action`, `menu`, `target`, `summary`, `role` |
| | `LOCK` | (만들지 않음) | 실제 계정에만 있어 가짜 잠금과 구분되기 때문 |

- 잠금 이벤트는 `login_history`의 `LOCKED` 행이 기준이라 **실제 계정과 가짜 잠금(없는 ID·비활성)이 같은 모양**으로 만들어진다(계정 존재 여부가 드러나지 않음). **한계**: 잠금된 뒤 시도가 한 번도 없으면 잠금 이벤트는 생기지 않는다.
- **저장 방식**: `normalized_event`가 `raw_log` 참조를 필수로 가지므로 원문 대용 행 `[login_history#123] event=login_failed user=admin ...`(`parse_status=SUCCESS`)과 `parse_result`(SUCCESS, 규칙 없음)를 함께 넣는다. 시각은 DB 행의 `created_at`(서버 시각). `extra`에는 `user`·`src_ip` 외 필드와 `event`, `source`, `source_id`가 들어간다.
- **내부 수집 대상**: `parse.self_target_name`("SIEM 자체 기록") 이름의 수집 대상(`FILE_UPLOAD`, 127.0.0.1)을 파서가 없으면 **자동으로 만든다**(설치본마다 ID가 달라도 이름으로 찾는다). 이 대상은 수집 대상 목록과 수집 통계에서 **숨기고**, 웹에서 수정·삭제하면 400 `시스템 내부 수집 대상은 변경할 수 없습니다`, 같은 이름으로 등록하면 `이 이름은 시스템 내부 수집 대상이 사용합니다`. 로그 조회 필터용 `GET /api/logs/targets`에는 포함된다.
- **syslog 경로**: `siren:` 줄은 이제 일반 Syslog로 `syslog_generic`이 된다(규칙 80은 비활성, 엔진도 `SIEM_AUDIT` category를 시도하지 않음). 웹의 자체 기록(`services/selflog.py`)은 계속 로컬 syslog(authpriv, ident `siren`)로 나가며, 이것은 **외부 보관·사본용**이다. 형식은 `siren: event=<이름> key=value ...`이고 `quote()`가 제어문자를 제거하고 공백·`"`·`=`가 있으면 따옴표로 감싼다. 커밋된 뒤에만(`after_commit`) 비동기 큐(`SELFLOG_QUEUE_MAX` 1000, 가득 차면 버리고 센다, 종료 시 2초간 비움)로 보내 syslog가 막혀도 요청은 기다리지 않는다. 끄기: `SIREN_SYSLOG_ENABLED=0`.
- 탐지 규칙 `SIEM 로그인 반복 실패`(3.5)가 `siren_login_failed`를 읽는다. 운영 확인 결과 위조 문자열 2종이 `syslog_generic`이 되었다.

### 3.10 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 파서는 별도 프로세스, `parse_status`가 큐** | 수집기와 같은 이유(웹과 분리, 재시작 중에도 수집 유지). 별도 큐 서버 없이 DB 한 줄 상태로 충분하다. `SKIP LOCKED`로 중복 처리 없이 병렬화 가능. heartbeat는 `PARSER` 행 |
| **Q2 기본 규칙으로 모두 정규화** | 조사 중에는 아직 규칙이 없는 로그도 검색할 수 있어야 한다. 실패로 두면 이벤트 검색에서 사라진다. Syslog 형식이 아닐 때만 FAIL |
| **Q3 규칙은 SQL 시드, 화면은 조회만** | 정규식 편집 UI는 검증·권한·ReDoS 방어까지 필요하다. 시드로 시작하고 관리 화면은 영역 8에서 |
| **Q4 시각** | 원문 시각이 사건 시각이다. 시간대가 없으면 설정 시간대로 간주, 연도는 가장 가까운 해로 추론, 해석 불가는 `TIME_FORMAT` 실패로 드러낸다 |
| **Q5 재파싱은 FAIL만** | 성공 건을 다시 만들면 이벤트 중복과 탐지 연결 꼬임. 회차를 남겨 이력을 본다 |
| **Q6 → Q16 자체 이벤트의 원천은 DB** | 처음엔 syslog 경유로 설계했으나 누구나 같은 줄을 만들 수 있었다. 서버가 쓴 DB 행을 원천으로 해 위조를 막고, 실제·가짜 잠금을 같은 모양으로 유지한다 |
| **Q7 기본 규칙 범위** | 필수 범위에 방화벽 차단, 비밀번호·그룹 변경을 더했다. Ubuntu와 RHEL 문구를 모두 다룬다. 웹은 `http_403`(경로 탐색 탐지용)과 `http_access` |
| **Q8 원문 키워드 검색** | 풀스캔 비용 때문에 기간 필수(7일)와 1,000건 상한. `ILIKE`의 특수문자는 글자 그대로 |
| **Q9 별도 앱 삭제** | 저장소 루트의 별도 파싱 앱은 삭제했다(v0.116). 같은 기능은 이 장의 본체로 대체 |
| **Q10 1회 = 1건** | 반복 행위 탐지의 임계값이 뜻대로 동작하려면 사건 하나가 이벤트 하나여야 한다 |
| **Q11 로그 유형은 이벤트를 따른다** | 한 수집 대상이 인증·시스템·웹 로그를 함께 보낼 수 있다 |
| **Q12 시각 위조 방지(H2)** | 미래 시각으로 탐지를 영구히 끌 수 있었다. 임계(300초)를 넘는 차이는 수신 시각으로 바꾸고 원문 시각은 `claimed_time`에 남긴다. 업로드는 과거 분석이라 예외. 탐지 쪽도 `LEAST`/`min`으로 이중 방어 |
| **Q13 규칙 대상 제한(H1)** | 원문 전체 검색이 아니라 헤더 program이 맞는 규칙만 본문 시작에 적용. 웹 User-Agent 안의 `sshd … Failed password`로 이벤트를 위조하는 것(재현됨)을 막는다. 송신 서버가 program 자체를 `sshd`로 위조하는 것은 syslog의 근본 한계라 송신 측 설정, TCP·TLS, 방화벽으로 완화한다 |
| **Q14 반복 메시지는 N건** | `message repeated N times`를 1건으로 세면 반복 행위 탐지가 덜 센다(이 VM에서 20 → 22건). extract `repeat` group만, 상한 10으로 1패킷 증폭을 막는다 |
| **Q15 원문 열람은 ADMIN·ANALYST** | 아이디 칸에 잘못 친 비밀번호나 URL 토큰이 원문·`extra`·사용자명에 있다. VIEWER에게는 원문, `normalized_json`, 허용 목록 밖의 `extra`, 로그인 실패 계열 `user_account`를 숨기고 `q`·`user` 검색(결과 유무로 추측 가능)도 막는다. 새 `extra` 키는 기본 숨김(허용 목록 방식) |
| **Q16 자체 이벤트 원천을 DB로** | 위 3.9. 수집기 포트로 직접 보내면 루프백 송신지 제한과 rsyslog 필터를 모두 우회할 수 있었다 |
| **원본과 이벤트를 모두 보관** | 원문을 보존하므로 규칙을 고친 뒤 다시 해석할 수 있고, 상세 화면은 원문과 필드를 나란히 보여 필드 추출이 맞는지 확인한다(No 73) |

#### 보안 점검 대응 요약

| 항목 | 문제 | 대응 |
|---|---|---|
| H1 | 원문 중간 문자열로 이벤트 위조(웹 User-Agent) | `program_pattern`, 본문 시작 고정(3.4) |
| H2 | 미래 시각으로 탐지 영구 억제 | 시계 차이 임계 초과 시 수신 시각 사용, 탐지 `LEAST`/`min`(3.6) |
| M2 | 정규식 최악 비용 | 시작 고정, `{0,N}` 상한, `PARSE_MATCH_MAX_BYTES`(382ms → 2.4ms), sudo 선형 패턴 |
| N1 (Q16) | syslog 경유 자체 이벤트 위조 | DB 감시(3.9), 규칙 80 비활성 |
| D2 (Q15) | 원문·사용자명 노출 | VIEWER 마스킹(3.8.1) |
| L4 | 큰 OFFSET | `page × size ≤ 10^6`(3.8) |
| L5 | 정규식 노출 | 규칙 정규식은 ADMIN·ANALYST만 |
| 기타 | 검색 시간 폭주, 자체 기록 지연, 무한 재처리, 긴 아이디, 연말 연도 | `statement_timeout`(`LOGS_QUERY_TIMEOUT_MS`), 비동기 큐(`SELFLOG_QUEUE_MAX`), 의심 행 1건 처리(`PARSE_MAX_INFLIGHT_RETRY`), 256자 추출·100자 저장·`user_truncated`, 다음 해 후보 |

### 3.11 운영

#### 파서 실행·종료

```
user@vm:~/바탕화면/capstone/backend$ .venv/bin/python -m parser
```

수집기(`python -m collector`)와 별개 프로세스다. 종료는 `Ctrl+C` 또는 `SIGTERM`. 서비스로 돌릴 때는 2.8.3의 systemd 예시와 같은 형태(포트 권한은 불필요)로 유닛을 만든다. 파서가 꺼져 있으면 `raw_log`가 `PENDING`으로 쌓이고, 켜면 `received_at` 순으로 따라잡는다. **SIEM 자체 이벤트(`siren_*`)도 파서가 만든다**(파서가 꺼져 있으면 만들어지지 않지만, 켜면 커서 이후 행부터 이어서 만든다. 단 첫 기동 때는 소급하지 않는다).

#### DB 적용

```
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh siren_db 08 99
```

08은 여러 번 실행해도 안전하다(규칙은 같은 이름이면 내용 갱신, 설정값은 이미 있으면 유지, `program_pattern` 컬럼은 `ADD COLUMN IF NOT EXISTS`). 08을 다시 실행하면 이전 방식의 규칙(`SIEM_AUDIT`)이 비활성이 되고 옛 설정 `parse.self_sender_cidrs`가 지워진다. `ensure_partitions`를 `parse_result`까지 다루도록 **다시 정의**하므로, 07만 단독으로 다시 실행하면 예전 정의로 돌아간다. **07 뒤에는 08도 함께** 실행한다.

#### 송신 서버 권장

`message repeated N times` 줄이 생기지 않게 송신 서버 rsyslog에 `$RepeatedMsgReduction off`를 둔다(파서는 N건으로 펼치지만 상한 10을 넘는 반복은 잘린다). 송신 측에서 program 이름이 위조되지 않게 TCP·TLS·방화벽으로 신뢰 구간을 지킨다.

#### 테스트(pytest) 주의

**pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행해야 한다.** 테스트의 로그인·관리자 작업이 자체 기록을 실제 syslog로 보내면 운영 DB에 오탐 경보가 생긴다(3.12의 발견). `SIREN_SYSLOG_ENABLED=0 .venv/bin/pytest`로 실행한다. 파서·조회 테스트는 `tests/test_parse_*.py`, `test_logs_api*.py`, `test_selflog*.py`, `test_detect_h2.py`에 있다(이 문서 작성 중 실행하지 않음).

### 3.12 검증 결과 (개발 VM, 전달받은 내용)

- 이 VM의 실제 로그 **1,884건을 모두 정규화**했고 실패는 0건이다: `syslog_generic` 1,468, `ssh_login_success` 202, SIEM 자체 기록 199, `ssh_auth_failed` 8, `sudo_exec` 5, `pam_auth_failure` 2.
- **처음으로 전 구간이 이어졌다**: 같은 IP의 SSH 실패 12건이 "SSH 반복 인증 실패(CRITICAL, 12회/5분)" 위협과 경보로 생성되었고, 새벽에 실제로 SSH로 접속한 기록도 "운영 시간 외 로그인(MEDIUM)" 경보가 되었다.
- 발견된 문제: pytest의 자체 기록이 실제 syslog로 나가 운영 DB에 오탐 경보가 생겼다 → 테스트 중 자체 기록을 끈다.
- **보안 점검 후 운영 확인**: 위조 문자열 2종이 `syslog_generic`이 되는 것을 확인했다. DB 감시가 로그인 실패를 약 10초 안에 `siren_login_failed`로 만들었다. 반복 메시지 펼치기로 이 VM의 SSH 실패가 20건에서 22건으로 바로잡혔다. 정규식 최악 비용이 382ms에서 2.4ms로 줄었다.

이 문서를 쓰면서 파서·API를 직접 실행하지는 않았다. 위 결과는 전달받은 내용이다.

---

## 부록 A 설정값 목록

원칙은 0.3. "반영"은 값을 바꾼 뒤 적용되는 시점이다(캐시 = `SETTINGS_CACHE_SEC`, 기본 60초, 프로세스마다 따로).

### A.1 system_setting (DB, 화면에서 변경)

시드: `06_system_setting.sql`, `07_collect.sql`, `08_parse.sql`.

| 영역 | 키 | 기본값 | 쓰임 | 반영 |
|---|---|---|---|---|
| 인증 | `auth.session_idle_min` | 30 | 유휴 만료(분, 슬라이딩) | 캐시 후 다음 활동부터 |
| 인증 | `auth.session_absolute_hours` | 12 | 절대 만료(시간). 명세 외 추가 | 캐시 후. 매 요청 직접 검사하므로 기존 세션에도 적용 |
| 인증 | `auth.lock_fail_count` | 5 | 로그인 연속 실패 허용 횟수. 비밀번호 변경 오입력 한도 겸용 | 캐시 후 |
| 인증 | `auth.lock_minutes` | 15 | 잠금 시간(분) | 캐시 후(이미 걸린 잠금은 그대로) |
| 인증 | `auth.password_min_length` | 10 | 비밀번호 최소 길이 | 캐시 후 |
| 인증 | `auth.password_max_length` | 128 | 비밀번호 최대 길이, 해시 입력 절단 길이 | 캐시 후 |
| UI | `ui.session_refresh_sec` | 60 | 화면의 `/auth/me` 호출 주기(초) | 화면 새로고침 후 |
| UI | `ui.alert_poll_sec` | 30 | 경보 건수·수집기 상태 갱신 주기(초) | 화면 새로고침 후 |
| UI | `ui.notice_redirect_ms` | 1500 | 안내 후 이동 지연(밀리초) | 화면 새로고침 후 |
| UI | `ui.raw_search_max_days` | 7 | 원본·이벤트·결과 조회 최대 기간(일) | 캐시 후 |
| 수집 | `collect.syslog_default_port` | 514 | Syslog 대상 포트 기본값(안내용) | 캐시 후 |
| 수집 | `collect.syslog_job_window_min` | 60 | Syslog 이력 구간(분, 1~1440) | 현재 구간 종료 후 |
| 수집 | `collect.dedup_window_min` | 10 | 중복 판단 범위(분). 업로드·REST만(Syslog는 적용 안 함) | 캐시 후 |
| 수집 | `collect.target_refresh_sec` | 10 | 수집기가 대상 목록·REST 일정을 다시 읽는 주기(초) | 캐시 후 |
| 수집 | `collect.heartbeat_sec` | 10 | 수집기 상태 갱신 주기(초) | 캐시 후 |
| 수집 | `collect.heartbeat_stale_sec` | 30 | 이 시간 넘게 신호 없으면 "중지"(웹이 판단) | 캐시 후 |
| 파싱 | `parse.default_timezone` | `"Asia/Seoul"` | 시간대 없는 로그 시각의 시간대(IANA 이름) | 캐시 후 |
| 파싱 | `parse.clock_skew_warn_sec` | 300 | 발생-수신 시각 차이가 넘으면 `extra.time_skew_sec` 기록하고 `event_time`을 수신 시각으로 바꿈(업로드 제외, `claimed_time`에 원문 시각) | 캐시 후 |
| 파싱 | `parse.rule_refresh_sec` | 30 | 파서가 규칙을 다시 읽는 주기(초) | 해당 주기 후 |
| 파싱 | `parse.heartbeat_sec` | 10 | 파서 상태 갱신 주기(초) | 캐시 후 |
| 파싱 | `parse.heartbeat_stale_sec` | 30 | 이 시간 넘게 신호 없으면 "중지" | 캐시 후 |
| 파싱 | `parse.retry_max_rows` | 10000 | 재파싱 1회 최대 건수 | 캐시 후 |
| 파싱 | `parse.repeat_expand_max` | 10 | `message repeated N times`를 펼칠 최대 이벤트 수(넘으면 `extra.repeat_truncated`) | 캐시 후 |
| 파싱 | `parse.self_target_name` | `"SIEM 자체 기록"` | 자체 이벤트용 내부 수집 대상 이름(없으면 파서가 만듦, 화면에서 숨김) | 캐시 후 |
| 파싱 | `parse.self_watch_lag_sec` | 5 | DB 감시: `created_at`이 이 초 지난 행만 읽음(커밋 순서와 ID 순서 차이로 인한 누락 방지) | 캐시 후 |
| 보관(영역 8) | `log.retention_days` | 90 | 원본 로그 보관 기간(일) | (영역 8) |
| 보관(영역 8) | `log.purge_time` | `"03:00"` | 보관 기간 경과 로그 삭제 시각 | (영역 8) |
| 탐지(영역 5) | `detect.default_window_sec` | 300 | 기본 탐지 시간 창 | 캐시 후 |
| 탐지(영역 5) | `detect.default_threshold` | 10 | 기본 탐지 임계 횟수 | 캐시 후 |

### A.2 환경변수 (`.env`, 기본값은 `config.py`)

모두 **재시작해야** 반영된다. 웹·수집기·파서가 같은 `.env`를 읽는다. 앞부분 6개는 필수다.

| 구분 | 변수 | 기본값 | 쓰임 |
|---|---|---|---|
| 공통(필수) | `SECRET_KEY`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | - | Flask 키, DB 접속(앱 롤). `SECRET_KEY`는 인증에 쓰이지 않는다(DB 세션) |
| 웹 | `APP_PROFILE` | `prod` | `dev`면 `/api/dev/*` 등록 |
| 웹 | `APP_HOST`, `APP_PORT` | `0.0.0.0`, `31345` | `python run.py` 주소·포트 |
| 웹 | `FLASK_DEBUG` | `0` | `1`이면 디버거(`config.APP_DEBUG`). 운영은 반드시 0 |
| 웹 | `MAX_REQUEST_BYTES` | `65536` | 요청 본문 최대 크기, 초과 413 |
| 공통 | `SETTINGS_CACHE_SEC` | `60` | `system_setting` 캐시 시간(초) |
| 인증 | `SESSION_TOKEN_COOKIE` | `session_token` | 세션 쿠키 이름 |
| 인증 | `SESSION_COOKIE_SECURE` | `0` | `1`이면 쿠키에 `Secure`(HTTPS 전용). HTTP에서 켜면 로그인이 유지되지 않음 |
| 인증 | `ARGON2_TIME_COST` / `ARGON2_MEMORY_KIB` / `ARGON2_PARALLELISM` | `2` / `19456` / `1` | Argon2id 파라미터(바꾸면 다음 로그인 때 재해시). 해시기는 처음 쓸 때 한 번 만듦 |
| 인증 | `AUTH_GHOST_MAX` | `10000` | 없는 ID 가짜 잠금 항목 최대 수 |
| 인증 | `AUTH_MAX_CONCURRENT` | `4` | 로그인·비밀번호 변경 동시 처리 상한, 초과 429 |
| 탐지(영역 5) | `DETECTION_ENABLED` / `DETECTION_INTERVAL_SEC` / `DETECTION_BATCH_SIZE` / `DETECTION_STARTUP_LOOKBACK_MIN` | `1` / `10` / `1000` / `60` | 탐지 엔진 실행·주기·배치·기동 시 되짚는 범위 |
| 수집(웹) | `UPLOAD_MAX_BYTES` | `52428800` | 업로드 최대 크기(50MB), 초과 413 |
| 수집(웹) | `UPLOAD_DIR` | `backend/instance/uploads` | 업로드 저장 디렉터리. 웹·수집기가 같은 경로를 봐야 함 |
| 수집(웹) | `UPLOAD_MIN_FREE_BYTES` | `1073741824` | 저장 후에도 남아야 하는 디스크 공간(1GB), 부족하면 507 |
| 수집기 | `SYSLOG_BIND`, `SYSLOG_PORT` | `0.0.0.0`, `5514` | 수신 주소·포트(UDP·TCP 공용). 514는 특권 포트(2.8.3) |
| 수집기 | `SYSLOG_MAX_MESSAGE_BYTES` | `8192` | 메시지 최대 길이, 초과분 절단 |
| 수집기 | `SYSLOG_MAX_TCP_CONN` / `SYSLOG_MAX_TCP_CONN_PER_IP` | `100` / `4` | TCP 동시 연결 상한(전체 / IP당) |
| 수집기 | `SYSLOG_TCP_IDLE_SEC` | `60` | 유휴 TCP 연결을 끊는 시간 |
| 수집기 | `COLLECT_UNKNOWN_MAX` | `1000` | 미등록 송신지 추적 항목 수 상한 |
| 수집기 | `COLLECT_FLUSH_SEC` / `COLLECT_BATCH_SIZE` | `1` / `500` | 저장 주기(초) / 한 번에 저장하는 최대 건수 |
| 수집기 | `COLLECT_BUFFER_MAX` / `COLLECT_BUFFER_MAX_BYTES` | `100000` / `134217728` | DB 장애 중 버퍼 상한(건수 / 바이트). 초과 시 버리고 `buffer_dropped` 집계 |
| 수집기 | `REST_TIMEOUT_SEC` / `REST_TOTAL_TIMEOUT_SEC` | `10` / `30` | 소켓 읽기 1회 / 요청 전체 시간 상한 |
| 수집기 | `REST_MAX_RESPONSE_BYTES` | `10485760` | REST 응답 최대 크기(10MB) |
| 수집기 | `REST_TOKEN_PREFIX` | `COLLECT_TOKEN_` | `api_credential_ref`로 쓸 수 있는 환경변수 이름 접두사(웹·수집기 공통) |
| 수집기 | `REST_ALLOWED_PRIVATE` | (빈 값) | REST에서 허용할 내부 주소(쉼표 구분, `IP:포트`·`[IPv6]:포트`·CIDR). 개발 VM: `127.0.0.1:18080` |
| 수집기 | `UPLOAD_POLL_SEC` | `2` | 업로드 대기 작업 확인 주기 |
| 수집기 | (REST 토큰) | - | 대상의 `api_credential_ref`와 같은 이름의 변수. 예: `COLLECT_TOKEN_FAKE_API=abc123` |
| 파서 | `PARSE_BATCH_SIZE` / `PARSE_POLL_SEC` | `500` / `1` | 한 번에 가져와 처리하는 건수(자체 이벤트 감시도 같은 크기) / 대기 행이 없을 때 다시 확인하는 주기(초) |
| 파서 | `PARSE_MATCH_MAX_BYTES` | `2048` | 규칙 정규식을 대 보는 본문 앞 글자 수(정규식 비용 상한) |
| 파서 | `PARSE_MAX_INFLIGHT_RETRY` | `3` | 처리 도중 파서가 종료된 표시가 이 횟수를 넘은 원본은 FAIL(`반복 처리 실패`)로 건너뜀 |
| 웹(3장) | `RAW_SEARCH_MAX_ROWS` | `1000` | 원본·이벤트 검색 결과 전체 상한(건) |
| 웹(3장) | `LOGS_QUERY_TIMEOUT_MS` | `5000` | 로그 조회 목록 쿼리 시간 상한(ms). 넘으면 400 |
| 웹(3장) | `SELFLOG_QUEUE_MAX` | `1000` | 자체 기록(syslog 사본) 전송 큐 최대 건수. 가득 차면 버림 |
| 웹(3장) | `SIREN_SYSLOG_ENABLED` / `SIREN_SYSLOG_IDENT` | `1` / `siren` | SIEM 자체 기록 **syslog 사본** 사용 / syslog 프로그램 이름 (**pytest는 0으로 실행**). 자체 이벤트 자체는 DB 감시로 만들어지므로 이 값과 무관 |
| `init_db.sh` | `DB_OWNER`, `DB_TEST_NAME` | `siren_db`, `siren_test` | 소유자 롤, `--test`가 만드는 DB 이름 (`DB_USER`는 공통과 같은 이름이며 이 스크립트에서 필수) |
| 프론트 | `VITE_API_TARGET` | `http://localhost:31345` | `npm run dev`가 `/api`를 넘길 백엔드 주소 (`frontend/.env`) |

---

## 부록 B API 목록

모든 경로는 `/api` 아래. "공개"는 로그인 없이 호출할 수 있다(가드의 `PUBLIC`, 1.4). 그 외는 로그인 필요. 응답·상태코드의 자세한 내용은 각 장.

| 영역 | 메서드 | 경로 | 권한 | 장 |
|---|---|---|---|---|
| 공통 | GET | `/health` | 공개 | 1.4 |
| 인증 | GET | `/auth/policy` | 공개 | 1.3.1 |
| 인증 | POST | `/auth/login` | 공개 | 1.3.2 |
| 인증 | POST | `/auth/logout` | 공개 | 1.3.3 |
| 인증 | GET | `/auth/me` | 로그인 | 1.3.4 |
| 인증 | POST | `/auth/password` | 로그인 | 1.3.5 |
| 수집 | GET | `/collect-targets`, `/log-types` | 로그인(내부 대상은 목록에서 숨김) | 2.4.1 |
| 수집 | POST, PUT, DELETE | `/collect-targets`, `/collect-targets/<id>` | ADMIN | 2.4.1 |
| 수집 | POST | `/collect-targets/<id>/uploads` (multipart, Origin 필수) | ADMIN·ANALYST | 2.4.2 |
| 수집 | GET | `/collect/status` | 로그인 | 2.4.3 |
| 수집 | GET | `/collect/stats` | 로그인 | 2.4.4 |
| 수집 | GET | `/collect/errors`, `/collect/jobs` | 로그인 | 2.4.5 |
| 수집 | GET | `/collect/cron-preview` | 로그인 | 2.4.6 |
| 조회·파싱 | GET | `/logs/raw`, `/logs/raw/<id>` | 로그인(원문·`q` 검색은 ADMIN·ANALYST만, VIEWER는 마스킹) | 3.8, 3.8.1 |
| 조회·파싱 | GET | `/logs/events`, `/logs/events/<id>` | 로그인(`user` 검색·`normalized_json`·`raw`는 ADMIN·ANALYST만) | 3.8, 3.8.1 |
| 조회·파싱 | GET | `/logs/parse-failures`, `/logs/parse-results` | 로그인 | 3.8 |
| 조회·파싱 | POST | `/logs/reparse` | ADMIN·ANALYST | 3.7, 3.8 |
| 조회·파싱 | GET | `/logs/rules` | 로그인(정규식은 ADMIN·ANALYST만) | 3.8.1 |
| 조회·파싱 | GET | `/logs/targets`, `/logs/event-types`, `/logs/parser/status` | 로그인 | 3.8 |
| 개발 | (다수) | `/dev/*` (`APP_PROFILE=dev`일 때만) | ADMIN | 0.5 |

탐지·경보 API(`/alerts/*`, `/detection-rules/*` 등)는 이 명세의 범위 밖이다. 이들은 변경 API에서 `require_writable`로 VIEWER를 막는다.

---

## 부록 C 알려진 한계

### C.0 공통

- **설정 캐시(`SETTINGS_CACHE_SEC`)**: 정책 값을 바꿔도 최대 그 시간, 프로세스마다 따로 반영된다. 캐시 주기와 Argon2 객체(`ARGON2_*`)는 프로세스 시작 시 한 번만 정해져 바꾸면 재시작이 필요하다. 화면 주기(`ui.*`)는 새로고침해야 반영된다. 이미 발급된 세션의 `expires_at`은 바뀌지 않는다.
- **프로세스 메모리 상태는 프로세스마다 따로다.** 가짜 잠금, 비밀번호 변경 오입력 카운터, 동시 처리 상한, 수집기의 누적 카운터와 미등록 송신지 집계는 메모리에 있어 재시작하면 초기화되고, 같은 서비스를 여러 프로세스로 띄우면 따로 센다. 다중 프로세스로 운영하기 전에 DB나 공유 저장소로 옮겨야 한다(수집기는 같은 포트를 열므로 여러 개 띄울 수 없다).
- 로컬에서 실행해 보지 못한 항목은 각 장에 따로 표시했다.

### C.1 인증 (1장)

1. **비밀번호 변경 화면의 오입력 카운터는 프로세스 메모리(`_pw_fail`)에 있다.** 서버를 재시작하면 초기화되고, 서버 프로세스가 여러 개면 따로 센다. 필요하면 `admin_session` 컬럼으로 옮긴다(코드에 `ponytail:` 주석).
2. **미접속 세션은 `EXPIRED`가 기록되지 않는다.** 만료는 그 토큰이 다음 요청에 쓰일 때 감지한다. 브라우저를 닫고 돌아오지 않으면 `revoked_at`도, `EXPIRED` 이력도 남지 않는다(`expires_at`이 지났으므로 접근은 불가).
3. 계정 잠금은 이미 로그인된 세션을 끊지 않는다.
4. **가짜 잠금(`_ghost`)도 프로세스 메모리에 있다.** 재시작하면 초기화되고 다중 프로세스면 따로 센다. `AUTH_GHOST_MAX`(기본 10000)개를 넘으면 오래된 항목부터 지운다. 동시 처리 상한(`AUTH_MAX_CONCURRENT`)도 프로세스별이다. 다중 프로세스로 운영하기 전에 DB나 공유 저장소로 옮겨야 한다.
   `pg_advisory_xact_lock(hashtextextended(...))`는 PostgreSQL 11 이상이 필요하다. 같은 로그인 ID의 로그인은 직렬로 처리되므로 한 ID에 시도가 몰리면 대기한다.
5. 로그인 ID 비교는 대소문자를 구분한다(`login_id = %s`). 반면 "아이디 포함 금지" 검사는 대소문자를 무시한다.
6. 비활성 계정의 기존 세션은 다음 요청에서 폐기되지만 `EXPIRED`/`LOGOUT` 이력은 남지 않는다. 413은 `register_error_handlers(bp)`를 쓰는 Blueprint(`auth`, `alert`, `detection_rule`, `threat_event`, `code`, `collect_target`, 개발용 `dev_detect`)에서 `{"error": ...}` JSON으로 나간다. `main`(health)과 `frontend`는 처리기가 없지만 변경 요청을 받지 않는다.
7. `os.environ['SECRET_KEY']`는 필수 설정이지만 이 영역은 Flask 서명 세션을 쓰지 않는다(DB 세션 + 불투명 토큰). 값이 비어 있어도 인증에는 영향이 없다.
8. 인증 테스트는 `backend/tests/test_auth*.py`(함수 55개)에 있다. 테스트 DB는 `./init_db.sh --test`로 만든다. 이 문서 작성 중에는 실행해 보지 않았다.

### C.2 수집 (2장)

1. **UDP 출발지 IP는 위조할 수 있다.** IP로 대상을 식별하므로 위조된 패킷이 등록된 대상의 로그로 저장될 수 있다. 신뢰 구간(내부망, 방화벽)에서만 받아야 한다.
2. **UDP는 유실될 수 있다.** 수신 버퍼가 차거나 수집기가 꺼져 있으면 사라진다. 유실을 막으려면 송신 측 TCP + 디스크 큐(2.8.4)를 쓴다.
3. **REST 내부 주소 차단의 한계.** `REST_ALLOWED_PRIVATE`에 넣은 주소는 내부여도 연결한다(허용 목록을 넓게 쓰면 방어가 약해진다). Python의 `ipaddress.is_private`는 **문서용 대역(`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` 등)도 내부로 판정**한다. 시험에서 이런 주소를 쓰면 `내부 주소 차단`이 나므로 허용 목록에 넣어야 한다. 웹 등록 검증은 IP 리터럴만 보고 도메인은 수집기가 판단하므로, 도메인 대상은 등록은 되어도 수집 때 FAIL할 수 있다.
4. **수집기가 꺼져 있으면 업로드 작업은 `RUNNING`으로 남는다.** 제한 시간이 없다. 수집기를 다시 켜면 처리한다.
5. **통계는 작업 시작 시각 기준이다.** Syslog 구간 작업의 건수는 구간 전체가 구간 시작 시각 하루에 묶인다. 기간 경계를 걸친 구간은 시작한 쪽에서만 집계된다.
6. **업로드 파일을 통째로 메모리에 읽는다**(`ponytail` 주석). 50MB 제한이라 허용했고, 상한을 올리면 스트리밍으로 바꿔야 한다.
7. **미등록 송신지 집계, 누적 카운터는 프로세스 메모리다.** 재시작하면 초기화된다. 수집기를 여러 개 띄우는 것은 지원하지 않는다(같은 포트).
8. **`errors_recent`는 읽으면 0이 된다.** 상태 `DEGRADED`는 한 heartbeat(10초) 동안만 보일 수 있다. 오류의 영구 기록은 `collect_job`(FAIL/PARTIAL)에 있다. 저장 실패가 `collect_job`을 만들지 못하는 경우(DB 장애)는 로그에만 남는다.
9. **TLS 미지원.** 대상 프로토콜이 `TLS`면 수신하지 않고 구간마다 `FAIL`만 기록한다.
10. **구간 기준이 KST 자정이다.** 파티션 경계는 UTC(`07`이 `SET TimeZone='UTC'`)라 두 기준이 다르다. 통계 날짜는 KST다.
11. **`syslog_port`는 수집에 쓰이지 않는다.** 포트 필드를 바꿔도 수집기는 `SYSLOG_PORT` 하나만 연다. 기본값 514(대상 설정)와 개발 포트 5514가 달라 혼동될 수 있다.
12. **월 파티션 자동 생성 타이머가 아직 없다.** 한 번 적용되면 2개월 뒤까지는 존재한다. 그 뒤에는 DEFAULT 파티션에 쌓이고, `ensure_partitions()`를 실행하면 옮겨진다.
13. 수집 테스트는 `backend/tests/test_collect_*.py`에 있다(전달받은 전체 결과: 244 passed / 1 skipped / 1 xfailed, skip·xfail은 파티션 함수 소유자 권한 관련). 이 문서 작성 중에는 실행하지 않았다.
14. **Syslog는 중복을 제거하지 않는다**(Q14). 송신 쪽 재전송(rsyslog 디스크 큐 재연결 등)으로 같은 줄이 두 번 들어올 수 있고, 수집 단계에서는 구분하지 않는다.
15. **TCP 재연결은 같은 로그를 다시 보낼 수 있다.** 수집기 재시작 중 쌓인 로그는 큐에서 한꺼번에(약 10초 안팎 뒤) 들어온다.

### C.3 조회·파싱 (3장)

1. **송신 서버가 program 이름을 위조하는 것은 막을 수 없다.** 규칙은 헤더 `program`이 맞을 때만 본문에 적용되므로(`program_pattern`) 원문 중간에 끼워 넣은 문자열로는 위조할 수 없지만, 등록된 송신 서버가 헤더의 program 자체를 `sshd`로 보내면 구별할 수 없다(syslog의 근본 한계). 송신 측 설정, TCP·TLS, 방화벽으로 신뢰 구간을 지킨다.
2. **정규식에 실행 시간 제한이 없다.** Python `re`에는 타임아웃이 없다. 지금은 규칙이 SQL 시드뿐이고, 본문 시작 고정·`{0,N}` 상한·앞 2,048글자 제한(`PARSE_MATCH_MAX_BYTES`)으로 최악 비용을 묶었다(382ms → 2.4ms). 규칙 관리 화면(영역 8)을 만들기 전에 별도 프로세스·타임아웃이나 `re2`를 도입해야 한다(코드의 `ponytail` 주석).
3. **잠금 이벤트(`siren_account_locked`)는 잠금 뒤 시도가 있어야 생긴다.** `login_history`의 `LOCKED` 행(잠금 중 첫 시도)이 기준이라, 잠금된 뒤 시도가 한 번도 없으면 만들어지지 않는다. 실제·가짜 잠금을 같은 모양으로 유지하기 위한 선택이다.
4. **자체 이벤트는 파서가 켜져 있어야 만들어지고, 첫 기동 때는 소급하지 않는다.** 커서가 없으면 현재 최대 ID부터 시작한다. `created_at`이 5초(`parse.self_watch_lag_sec`) 지난 행만 읽어 이벤트 생성이 그만큼 늦다.
5. **성공한 건은 재파싱하지 않는다.** 규칙을 고쳐도 이미 만든 이벤트는 그대로다.
6. **규칙은 SQL 시드로만 관리한다.** 화면에서 수정할 수 없고, 08을 다시 실행하면 같은 이름 규칙의 내용이 덮어써진다.
7. **RFC 3164 시각은 추정이다.** 연도는 가장 가까운 해로, 시간대는 `parse.default_timezone`으로 가정한다. 시계 차이가 300초를 넘으면 `event_time`이 수신 시각으로 바뀐다(업로드 제외). 장비 시간대가 다르면 실제 사건 시각이 보정되어 수신 시각으로 기록될 수 있다(`claimed_time`에 원문 시각).
8. **반복 메시지 펼치기는 상한 10건**이다. `message repeated 500 times`도 10건으로 잘리고 `extra.repeat_truncated`가 남는다. 송신 서버에서 `$RepeatedMsgReduction off`를 권장한다.
9. **`syslog_generic`이 대부분이다.** 실제 로그 1,884건 중 1,468건이 일반 Syslog다. 새 규칙이 필요한 로그는 프로그램별로 집계해서 찾는다.
10. **원본 검색은 기간(7일)·건수(1,000건)·시간(5초) 제한 안에서만 동작한다.** `ILIKE`라 대량 기간에는 느리다.
11. **VIEWER는 원문·사용자명·`extra` 대부분을 볼 수 없다.** 허용 목록 방식이라 새 `extra` 키는 기본 숨김이다. 분석이 필요한 사용자는 ANALYST 이상이어야 한다.
12. **원본이 보관 기간 경과로 삭제되면** 이벤트 상세의 `raw`가 null이다. `parse_result` 행은 재시도마다 늘어나며 보관 정책은 미구현이다.
13. **패키지 이름 `parser`**는 Python 3.9 이하의 표준 `parser` 모듈과 겹친다(3.10에서 제거). 개발 VM은 3.10이다.
14. **자체 기록 syslog 사본은 로컬 syslog에 의존한다.** rsyslog가 꺼져 있거나 전송 규칙(2.8.4)이 없으면 외부 보관 사본이 없다(DB 감시 이벤트에는 영향 없음). 큐가 가득 차면 버린다.
15. **pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행해야 한다**(3.11). 아니면 테스트가 실제 syslog로 보내 오탐 경보를 만든다.

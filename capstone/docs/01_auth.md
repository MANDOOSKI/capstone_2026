# 1. 로그인 및 인증 관리 기술 명세 (01_auth)

경보기 SIEM 관리자 페이지의 "1. 로그인 및 인증 관리" 구현 명세다. 기능정의서 2차 No 1–24가 대상이다.

> 기준: 브랜치 `feature/auth`의 실제 코드. 설계 결정(Q1–Q8)과 코드가 다르면 코드를 기준으로 썼다.
> 경로는 모두 `capstone/` 기준이다. 예: `backend/services/auth.py`

---

## 목차

1. [개요와 기능정의서 매핑](#1-개요와-기능정의서-매핑)
2. [구성 파일](#2-구성-파일)
3. [API 명세](#3-api-명세)
4. [전역 가드 규칙](#4-전역-가드-규칙)
5. [인증 흐름](#5-인증-흐름)
6. [사용 테이블과 기록 규칙](#6-사용-테이블과-기록-규칙)
7. [정책 값 키](#7-정책-값-키)
8. [프론트 연동 규칙](#8-프론트-연동-규칙)
9. [CLI와 DB 적용](#9-cli와-db-적용)
10. [설계 근거](#10-설계-근거)
11. [알려진 한계](#11-알려진-한계)
12. [설정값 목록](#12-설정값-목록)

---

## 1. 개요와 기능정의서 매핑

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

---

## 2. 구성 파일

### 백엔드 (`backend/`)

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

### 프론트 (`frontend/src/`)

| 파일 | 역할 |
|---|---|
| `api.js` | 공통 `api()` 래퍼. `X-Background`, 401 처리, `takeSession`/`setSession` |
| `App.jsx` | 사용자 표시, 세션 만료 카운트다운, 로그아웃(실패 시 안내만 띄우고 이동하지 않음), `#password` 메뉴 |
| `pages/LoginPage.jsx` | 로그인 폼, 안내 메시지(만료·로그아웃), 정책 문구 |
| `pages/PasswordPage.jsx` | 비밀번호 변경 폼, 입력 중 규칙 체크리스트 |

---

## 3. API 명세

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

### 3-1. GET /api/auth/policy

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

`password_max_length`는 `auth.password_max_length`, `ui_*` 세 값은 `ui.*` 키에서 온다(12장).

### 3-2. POST /api/auth/login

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

### 3-3. POST /api/auth/logout

본문은 `{}`면 된다. 쿠키가 없거나 이미 만료된 세션이어도 200이다.

```json
{ "message": "로그아웃되었습니다." }
```

응답에서 쿠키를 삭제한다. 유효한 세션이었다면 서버에서 `revoked_at`을 채우고 `login_history`에 `LOGOUT`을 남긴다.

### 3-4. GET /api/auth/me

로그인 필요. 응답 200은 3-2 성공 본문과 같다. 클라이언트는 `server_time - 로컬 시각`으로 시계 차이를 보정해 `expires_at`까지 남은 시간을 계산한다. `X-Background: 1`을 붙이면 세션 연장 없이 현재 만료 시각만 돌려준다.

| 상태 | 의미 |
|---|---|
| 200 | 유효한 세션 |
| 401 | 쿠키 없음, 만료, 폐기됨 → `{"error": "로그인이 필요합니다."}` |

### 3-5. POST /api/auth/password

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

### 3-6. 상태코드 요약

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

---

## 4. 전역 가드 규칙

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

---

## 5. 인증 흐름

### 5-1. 로그인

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

### 5-2. 요청 검증·만료·로그아웃·비밀번호 변경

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
- **만료 감지**: 서버에 타이머가 없다. 만료된 세션은 그 토큰이 다음 요청에 쓰일 때 폐기하고 `EXPIRED`를 남긴다(11장 한계 참고). 화면은 카운트다운이 0이 되면 스스로 로그인 화면으로 간다.
- **비밀번호 변경**:
  1. `admin_user`를 `FOR UPDATE`로 잠그고 현재 비밀번호 검증 (입력은 앞 128자로 잘라 항상 검증)
  2. 틀리면 세션별 카운터 +1. 기준 횟수(`auth.lock_fail_count`)에 닿으면 그 세션을 폐기하고 `login_history`에 `LOGOUT`/`PASSWORD_CHECK_FAILED`, 401 반환
  3. 맞으면 확인 입력·정책 검사 후 해시 저장, 본인의 **모든** 세션 폐기, 새 세션 발급, 감사 기록

---

## 6. 사용 테이블과 기록 규칙

DDL 전체는 `database/01_auth.sql`, `06_system_setting.sql`에 있다. 여기서는 이 영역이 쓰는 컬럼만 적는다.

### 6-1. admin_user (TB_01)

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

### 6-2. admin_session (TB_02)

| 컬럼 | 쓰임 |
|---|---|
| `token_hash` | 쿠키 토큰(`secrets.token_urlsafe(32)`)의 SHA-256 hex. 원문은 저장 안 함 |
| `client_ip`, `user_agent` | 로그인 시점 값 (`user_agent`는 500자 절단) |
| `created_at` | 로그인 시각. 절대 만료의 기준. 비밀번호 변경으로 세션이 재발급돼도 이 값을 이어 간다 |
| `last_activity_at` | 마지막 활동. `X-Background` 요청은 갱신 안 함 |
| `expires_at` | `least(활동 시각 + idle분, created_at + absolute시간)` |
| `revoked_at` | 로그아웃·만료 감지·비밀번호 변경·계정 비활성 시 기록 |

### 6-3. login_history (TB_03)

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

### 6-4. admin_audit_log (TB_04, INSERT 전용)

| action | menu | 언제 | `user_id` | 비고 |
|---|---|---|---|---|
| `LOCK` | `인증 관리` | 연속 실패로 잠금 발생 | NULL (시스템 자동) | `target_table=admin_user`, `after_value`={locked_until, failed_count} |
| `PASSWORD_CHANGE` | `인증 관리` | 비밀번호 변경 성공 | 변경한 본인 | `before_value`/`after_value`는 NULL. 해시를 넣지 않음 |
| `CREATE` | `인증 관리` | CLI `create-admin` | NULL (CLI는 요청 밖) | `after_value`={login_id, role}. `client_ip`도 NULL |
| `UNLOCK` | `인증 관리` | CLI `unlock-admin` | NULL | `target_id`=해제된 계정 번호 |

`siren_app`은 `login_history`에도 UPDATE/DELETE 권한이 없다(`99_grants.sql`). 이력은 INSERT·SELECT만 가능하다.

`audit()`는 호출한 트랜잭션 안에서 기록되므로, 이후 단계에서 예외가 나 롤백되면 같이 사라진다.

### 6-5. system_setting (TB_25)

`setting_key`(PK), `setting_value`(JSONB), `description`, `updated_by`, `updated_at`. 7장 참고.

---

## 7. 정책 값 키

`06_system_setting.sql`이 넣는 초기값이다. `services/settings.get(conn, key)`로 읽고 `SETTINGS_CACHE_SEC`(기본 60)초 동안 캐시한다. 값은 JSONB 숫자이며 코드에서 `int()`로 변환한다. 키·환경변수 전체 표는 12장.

| 키 | 초기값 | 쓰임 |
|---|---|---|
| `auth.session_idle_min` | 30 | 유휴 만료(분). 슬라이딩 |
| `auth.session_absolute_hours` | 12 | 절대 만료(시간). 명세 외 추가 |
| `auth.lock_fail_count` | 5 | 로그인 연속 실패 허용 횟수. 비밀번호 변경 화면의 오입력 한도에도 같은 값 사용 |
| `auth.lock_minutes` | 15 | 잠금 시간(분) |
| `auth.password_min_length` | 10 | 비밀번호 최소 길이 |
| `auth.password_max_length` | 128 | 비밀번호 최대 길이. 해시 입력 절단 길이 |
| `ui.session_refresh_sec` | 60 | 화면의 `/auth/me` 호출 주기(초) |
| `ui.alert_poll_sec` | 30 | 경보 건수 갱신 주기(초) |
| `ui.notice_redirect_ms` | 1500 | 안내 후 이동 지연(ms) |
| `collect.syslog_default_port` | 514 | Syslog 기본 포트 (수집 영역) |

같은 시드에 `log.retention_days`, `log.purge_time`, `detect.default_window_sec`, `detect.default_threshold`도 들어 있다. 이 영역과 무관하며 다른 영역이 쓴다.

값을 바꾸는 방법: `UPDATE system_setting SET setting_value = '20', updated_at = now() WHERE setting_key = 'auth.lock_minutes';` 후 최대 `SETTINGS_CACHE_SEC`(기본 60)초 뒤 반영된다. 서버 프로세스마다 캐시가 따로 있다.

비밀번호 규칙(`password_problems`):

| 규칙 | 사유 문구 |
|---|---|
| 길이 < 최소 | `N자 이상이어야 합니다.` |
| 길이 > 128 | `128자 이하여야 합니다.` |
| 영문(A–Z, a–z) 없음 | `영문을 포함해야 합니다.` |
| 숫자 없음 | `숫자를 포함해야 합니다.` |
| 특수문자 없음 (`string.punctuation` 32자) | `특수문자를 포함해야 합니다.` |
| 아이디 포함 (대소문자 무시) | `아이디를 포함할 수 없습니다.` |
| 현재 비밀번호와 동일 (변경 시) | `현재 비밀번호와 달라야 합니다.` |

---

## 8. 프론트 연동 규칙

### 8-1. api.js 래퍼

모든 화면은 `fetch`를 직접 쓰지 않고 `api(path, { method, body, background })`를 쓴다. 경로는 `/api` 뒤부터 쓴다 (예: `api('/auth/me')`).

- `Content-Type: application/json`을 항상 붙인다. POST/PUT/PATCH에 `body`가 없으면 `{}`를 보낸다(없으면 서버가 415).
- `background: true`면 `X-Background: 1`을 붙인다. **사용자가 한 행동이 아닌 자동 호출**(폴링)에 쓴다. 지금 쓰는 곳: `/health`, `/auth/me`, `/auth/policy`, `/alerts/summary`.
- 오류는 `Error`를 던진다. `err.status`(HTTP 코드), `err.problems`(비밀번호 사유 배열)가 붙는다.

### 8-2. 401 처리

로그인 요청(`/auth/login`)이 아닌 호출이 401을 받으면 `api()`가 직접 처리한다.

1. 현재 해시(`location.hash`)가 있고 `login`이 아니면 `sessionStorage.returnTo`에 저장
2. 서버가 준 `error` 문구를 `sessionStorage.loginMessage`에 저장
3. `location.hash = 'login'`으로 이동

그 뒤 같은 `Error`를 던지므로 호출한 화면의 `catch`도 실행된다.

### 8-3. returnTo와 안내 메시지

- `LoginPage`는 마운트 때 `takeSession('loginMessage')`로 안내 문구(만료·로그아웃)를 읽어 보여 주고 지운다.
- 로그인 성공 시 `takeSession('returnTo') || 'dashboard'`로 이동한다. `returnTo`는 해시 조각(예: `alerts`)이다.
- 값을 읽으면 바로 지운다(`takeSession`). `sessionStorage` 접근 실패는 무시한다.

### 8-4. 만료 카운트다운 (App.jsx)

- 정책(`GET /auth/policy`)을 받은 뒤에만 타이머를 시작한다. 받기 전에는 숫자 대체값을 쓰지 않는다.
- `/auth/me`를 `background`로 메뉴 이동 시와 `ui_session_refresh_sec`(기본 60)초마다 호출해 `expires_at`, `server_time`을 받는다. `offset = server_time - Date.now()`.
- 1초마다 남은 시간(`expires_at - (now + offset)`)을 `mm:ss`로 표시한다. 0 이하가 되면 "세션이 만료되었습니다. 다시 로그인하세요."와 함께 로그인 화면으로 이동한다.
- 일반(비 background) API 호출이 만료를 연장하지만 화면은 다음 `/auth/me` 호출 때 갱신된다. 표시 시간은 최대 `ui_session_refresh_sec`초 늦게 연장이 반영될 수 있다. 미확인 경보는 `ui_alert_poll_sec`마다, 비밀번호 변경 성공 후 이동은 `ui_notice_redirect_ms` 뒤에 한다. 관리자가 이 값을 바꾸면 새로고침해야 반영된다.
- 로그아웃 링크: `POST /auth/logout` 후 성공·실패와 무관하게 로그인 화면으로 이동.

### 8-5. 새 화면을 만들 때

- `api()`만 쓴다. 401은 자동 처리되므로 화면에서 따로 다루지 않아도 된다.
- 주기적으로 자동 호출하는 요청에는 `background: true`를 꼭 붙인다. 안 붙이면 자리를 비워도 세션이 만료되지 않는다.

---

## 9. CLI와 DB 적용

### 9-1. 계정 CLI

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

### 9-2. DB 적용

`sudo -u postgres`로 접속한 뒤 `SET ROLE siren_db`로 소유자를 맞춰 실행한다. **DB 롤 비밀번호는 묻지 않고 sudo 비밀번호만** 묻는다. 홈 디렉터리를 `postgres` 계정이 읽을 수 없어, SQL은 표준 입력으로 넘기고 `psql`은 `/tmp`에서 실행한다.

```
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh siren_db 06 99      # 개발 DB에 지정한 파일만
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh --test               # 테스트 DB(siren_test) 재생성 후 01 02 04 05 06 99 전체 적용
```

- 파일은 번호로 지정한다(`06` → `06_*.sql`). 하나라도 실패하면 `--single-transaction`으로 전체 롤백.
- 항상 sudo 권한이 필요하다. `--test`는 추가로 `dropdb`/`createdb`를 한다.
- 롤·DB 이름은 **환경변수 > `backend/.env` > 기본값** 순서로 정한다. `DB_USER`(앱 롤)는 필수이고, `DB_OWNER`(기본 `siren_db`), `DB_TEST_NAME`(기본 `siren_test`)은 선택이다. 이름은 식별자 형식(영문·숫자·밑줄)만 허용한다.
- `99_grants.sql`은 psql 변수 `app_role`을 받는다. `init_db.sh`가 `DB_USER` 값을 `-v app_role=...`로 넘기므로 파일을 직접 `psql`로 돌릴 때는 `-v app_role=<앱 롤>`을 줘야 한다(없으면 오류).
- `06_system_setting.sql`은 여러 번 실행해도 안전하다. 새 키를 추가한 뒤 다시 적용하면 된다.
- 새 테이블을 만들었으면 `99`(권한)를 다시 적용한다.
- 의존성: `pip install -r requirements.txt` (`argon2-cffi` 포함). 개발은 `requirements-dev.txt`.

### 9-3. 환경변수

| 변수 | 기본값 | 설명 |
|---|---|---|
| `SESSION_TOKEN_COOKIE` | `session_token` | 세션 쿠키 이름 |
| `SESSION_COOKIE_SECURE` | `0` | `1`이면 쿠키에 `Secure`. HTTPS 운영에서만 켠다. HTTP에서 켜면 쿠키가 전송되지 않아 로그인이 유지되지 않는다 |
전체 목록(기본값, 반영 시점)은 12장을 본다. 이 영역의 핵심만 적는다.

| 변수 | 기본값 | 설명 |
|---|---|---|
| `APP_PROFILE` | `prod` | `dev`일 때만 `/api/dev/*` 등록 |
| `AUTH_MAX_CONCURRENT` | `4` | 로그인·비밀번호 변경 동시 처리 상한, 초과 429 |
| `FLASK_DEBUG` | `0` | `1`일 때만 디버거 켜짐 |
| `ARGON2_*` | 2 / 19456 KiB / 1 | 해시 파라미터. 재시작 필요 |

---

## 10. 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 Argon2id** (`argon2-cffi`, 기본 m=19MiB·t=2·p=1, `.env`의 `ARGON2_*`) | 명세 권장안. 기본값은 OWASP 최소 권장치다. 서버 성능에 맞춰 코드 수정 없이 조절한다. bcrypt의 72바이트 절단 문제가 없다. 로그인 성공 시 `check_needs_rehash`로 파라미터가 달라졌으면 재해시해 점진 업그레이드 |
| **Q2 정책 값을 TB_25에** (`SETTINGS_CACHE_SEC` 캐시, 기본 60초) | 코드 수정 없이 시스템 설정 화면(영역 8)에서 바꿀 수 있다. 관리자가 화면에서 바꿀 값은 DB, 설치 환경마다 다른 값은 `.env`, 문구·상태코드·프로토콜 상수는 코드(12장). 요청마다 읽는 비용을 캐시로 줄였다. 번호 03은 파싱 영역이 쓰도록 비워 둠 |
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

## 11. 알려진 한계

1. **비밀번호 변경 화면의 오입력 카운터는 프로세스 메모리(`_pw_fail`)에 있다.** 서버를 재시작하면 초기화되고, 서버 프로세스가 여러 개면 따로 센다. 필요하면 `admin_session` 컬럼으로 옮긴다(코드에 `ponytail:` 주석).
2. **미접속 세션은 `EXPIRED`가 기록되지 않는다.** 만료는 그 토큰이 다음 요청에 쓰일 때 감지한다. 브라우저를 닫고 돌아오지 않으면 `revoked_at`도, `EXPIRED` 이력도 남지 않는다(`expires_at`이 지났으므로 접근은 불가).
3. **설정 캐시(`SETTINGS_CACHE_SEC`, 기본 60초).** 정책 값을 바꿔도 최대 그 시간, 프로세스마다 따로 반영된다. 캐시 주기, Argon2 객체(`ARGON2_*`)는 프로세스 시작 시 한 번만 정해져서 바꾸면 재시작이 필요하다. 화면 주기(`ui.*`)는 새로고침해야 반영된다. 이미 발급된 세션의 `expires_at`은 바뀌지 않고, 다음 활동부터 새 값이 적용된다.
4. 계정 잠금은 이미 로그인된 세션을 끊지 않는다.
5. **가짜 잠금(`_ghost`)도 프로세스 메모리에 있다.** 재시작하면 초기화되고 다중 프로세스면 따로 센다. `AUTH_GHOST_MAX`(기본 10000)개를 넘으면 오래된 항목부터 지운다. 동시 처리 상한(`AUTH_MAX_CONCURRENT`)도 프로세스별이다. 다중 프로세스로 운영하기 전에 DB나 공유 저장소로 옮겨야 한다.
   `pg_advisory_xact_lock(hashtextextended(...))`는 PostgreSQL 11 이상이 필요하다. 같은 로그인 ID의 로그인은 직렬로 처리되므로 한 ID에 시도가 몰리면 대기한다.
6. 로그인 ID 비교는 대소문자를 구분한다(`login_id = %s`). 반면 "아이디 포함 금지" 검사는 대소문자를 무시한다.
7. 비활성 계정의 기존 세션은 다음 요청에서 폐기되지만 `EXPIRED`/`LOGOUT` 이력은 남지 않는다. 413은 `register_error_handlers(bp)`를 쓰는 Blueprint(`auth`, `alert`, `detection_rule`, `threat_event`, `code`, `collect_target`, 개발용 `dev_detect`)에서 `{"error": ...}` JSON으로 나간다. `main`(health)과 `frontend`는 처리기가 없지만 변경 요청을 받지 않는다.
8. `os.environ['SECRET_KEY']`는 필수 설정이지만 이 영역은 Flask 서명 세션을 쓰지 않는다(DB 세션 + 불투명 토큰). 값이 비어 있어도 인증에는 영향이 없다.
9. 인증 테스트는 `backend/tests/`(`conftest.py`, `test_auth.py`, `test_auth_hardening.py`, 함수 55개)에 있다. 테스트 DB는 `./init_db.sh --test`로 만든다. 이 문서 작성 중에는 실행해 보지 않았다.

---

## 12. 설정값 목록

### 12-1. 값을 어디에 두나

| 종류 | 위치 | 예 |
|---|---|---|
| 관리자가 화면에서 바꿀 값 | `system_setting` (DB) | 잠금 횟수, 세션 시간, 화면 갱신 주기 |
| 설치 환경마다 다른 값, 시작 시 한 번 정하는 값 | `.env` -> `config.py` | DB 접속, 포트, Argon2 파라미터 |
| 설정 대상이 아닌 것 | 코드 | 오류 문구, 스타일, HTTP 상태코드, 프로토콜 상수 |
| DDL 컬럼 길이 | 코드 상수 | `LOGIN_ID_MAX_LENGTH`(50), `USER_AGENT_MAX_LENGTH`(500), `AUDIT_SUMMARY_MAX_LENGTH`(500) |

- 환경변수의 기본값은 `config.py` 한 곳에만 있다. 다른 코드는 `config_value('KEY')`(`services/common.py`)로 읽는다.
- DDL 컬럼 길이 상수는 테이블 정의와 같아야 한다. 테스트(`tests/`)가 DDL과 일치하는지 검증한다.
- 새 키를 추가할 때는 `06_system_setting.sql`에 행을 넣고 다시 실행한다. 파일은 `IF NOT EXISTS`, `ON CONFLICT DO NOTHING`이라 여러 번 실행해도 안전하고, 이미 있는 키의 값은 건드리지 않는다.

### 12-2. system_setting 키 (DB, 화면에서 변경)

| 키 | 기본값 | 쓰임 | 반영 시점 |
|---|---|---|---|
| `auth.session_idle_min` | 30 | 유휴 만료(분) | 캐시 후 다음 활동부터 |
| `auth.session_absolute_hours` | 12 | 절대 만료(시간) | 캐시 후. 매 요청 직접 검사하므로 기존 세션에도 적용 |
| `auth.lock_fail_count` | 5 | 로그인 연속 실패 허용 횟수 (비밀번호 변경 오입력 한도 겸용) | 캐시 후 |
| `auth.lock_minutes` | 15 | 잠금 시간(분) | 캐시 후 (이미 걸린 잠금은 그대로) |
| `auth.password_min_length` | 10 | 비밀번호 최소 길이 | 캐시 후 |
| `auth.password_max_length` | 128 | 비밀번호 최대 길이, 해시 입력 절단 길이 | 캐시 후 |
| `ui.session_refresh_sec` | 60 | 화면이 `/auth/me`를 다시 부르는 주기(초) | 화면 새로고침 후 |
| `ui.alert_poll_sec` | 30 | 미확인 경보 건수 갱신 주기(초) | 화면 새로고침 후 |
| `ui.notice_redirect_ms` | 1500 | 안내 문구 표시 후 화면 이동 지연(밀리초) | 화면 새로고침 후 |
| `collect.syslog_default_port` | 514 | Syslog 수집 대상 등록 시 포트를 비웠을 때의 기본 포트 (수집 영역이 사용) | 캐시 후 |

`ui_*` 세 값은 `GET /api/auth/policy` 응답에 `ui_session_refresh_sec`, `ui_alert_poll_sec`, `ui_notice_redirect_ms`로 나간다. 프론트는 정책을 받기 전에는 숫자 대체값을 쓰지 않고(타이머를 시작하지 않음), 받은 값으로 주기를 정한다. 관리자가 값을 바꾸면 사용자가 화면을 새로고침해야 반영된다.

### 12-3. 환경변수 (`.env`, 기본값은 `config.py`)

| 변수 | 기본값 | 쓰임 | 반영 시점 |
|---|---|---|---|
| `SECRET_KEY`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | (필수) | Flask·DB 접속 | 재시작 |
| `APP_PROFILE` | `prod` | `dev`면 `/api/dev/*` 등록 | 재시작 |
| `APP_HOST`, `APP_PORT` | `0.0.0.0`, `31345` | `python run.py` 실행 주소·포트 | 재시작 |
| `FLASK_DEBUG` | `0` | `1`이면 디버거 켜짐(`config.APP_DEBUG`). 운영은 반드시 0 | 재시작 |
| `MAX_REQUEST_BYTES` | `65536` | 요청 본문 최대 크기, 초과 413 | 재시작 |
| `SETTINGS_CACHE_SEC` | `60` | `system_setting` 캐시 시간(초) | 재시작 (캐시 객체는 시작 시 설정을 읽음) |
| `ARGON2_TIME_COST` / `ARGON2_MEMORY_KIB` / `ARGON2_PARALLELISM` | `2` / `19456` / `1` | Argon2id 파라미터. 해시기는 처음 쓸 때 한 번 만들어 둔다. 바꾸면 다음 로그인 성공 때 재해시 | 재시작 |
| `AUTH_GHOST_MAX` | `10000` | 가짜 잠금 항목 최대 수 | 재시작 |
| `AUTH_MAX_CONCURRENT` | `4` | 로그인·비밀번호 변경 동시 처리 상한, 초과 429 | 재시작 |
| `SESSION_TOKEN_COOKIE` | `session_token` | 세션 쿠키 이름 | 재시작 |
| `SESSION_COOKIE_SECURE` | `0` | `1`이면 쿠키에 `Secure` (HTTPS 전용) | 재시작 |

`init_db.sh` 전용: `DB_USER`(앱 롤, 필수, `99_grants.sql`의 `app_role`로 전달), `DB_OWNER`(소유자 롤, 기본 `siren_db`), `DB_TEST_NAME`(`--test`가 만드는 DB, 기본 `siren_test`).
프론트 전용: `VITE_API_TARGET`(`npm run dev`가 `/api`를 넘길 백엔드 주소, 기본 `http://localhost:31345`, `frontend/.env.example`).
예시와 설명은 `backend/.env.example`, `frontend/.env.example`에 있다.

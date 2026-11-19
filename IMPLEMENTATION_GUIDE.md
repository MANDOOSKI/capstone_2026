# 경보기 SIEM 구현 기능 및 DB 검증 가이드

작성 기준: 2026-11-16 현재 저장소. Ubuntu 24.04, React/Vite, Flask, PostgreSQL 16.

이 문서는 구현 기능, 실행 방법, 화면 테스트, 백엔드 동작을 확인하는 읽기 전용 SQL을 한곳에 모은 시연·검증용 안내서입니다. 기준 요구사항은 `docs/경보기_SIEM_WBS_인증테이블_연계.xlsx`의 **WBS(기능 상세)** 시트입니다.

## 1. 구현 범위

인증 관리의 말단 기능 11개와 DB 조회용 대시보드, 인증 상태 화면, 데이터 보존형 더미 적재기, 서버 실행·종료 스크립트를 구현했습니다. 더미 데이터 존재와 실제 수집·탐지 엔진 구현은 다릅니다.

| WBS | 구현 기능 | 처리 내용 | 확인 위치 |
| --- | --- | --- | --- |
| 1.1.1.1 | ID/PW 로그인 | 활성 계정 인증, 세션 발급, 마지막 로그인 갱신, 성공 시 대시보드, 실패 안내 | 로그인 / admin_user·admin_session·login_history |
| 1.1.1.2 | 비밀번호 해시 검증 | bcrypt.checkpw, 입력값과 저장 해시 비교 | 인증 상태·로그인 결과 / 아래 해시 확인 절 |
| 1.1.2.1 | 실패 횟수 | 실패 증가, 계정·시각 기록, 성공 초기화 | 인증 상태 / admin_user·login_history |
| 1.1.2.2 | 일시적 로그인 제한 | 정책 횟수에 도달하면 잠금, 시간 경과 후 다음 로그인 허용, LOCK 감사 기록 | 인증 상태 / admin_user·admin_audit_log |
| 1.2.1 | 로그아웃 | 세션 revoked_at 설정, 쿠키 삭제, LOGOUT 기록, 이전 쿠키 거부 | 하단 로그아웃 / admin_session·login_history |
| 1.3.1 | 세션 유지 | DB 토큰 해시 조회, 페이지 이동·요청 인증, 활동에 따른 만료 연장 | 인증 상태 / admin_session |
| 1.3.2 | 미사용 자동 로그아웃 | 마지막 활동·expires_at 검사, 만료 차단·안내, EXPIRED 기록 | 인증 상태·접속 이력 / admin_session·login_history |
| 1.4.1.1 | 비밀번호 정책 | DB 최소 길이, 영문·숫자·특수문자, UTF-8 72바이트 제한 | 비밀번호 변경·인증 상태 / system_setting |
| 1.4.2.1 | 현재 비밀번호 확인 | 변경 전에 bcrypt로 검증, 불일치 시 거절 | 비밀번호 변경 |
| 1.4.2.2 | 새 비밀번호 변경 | 확인값·정책·기존 암호와 다름 검사, 새 해시와 변경 시각 저장, 전체 세션 회수·감사 기록 | 비밀번호 변경 / admin_user·admin_session·admin_audit_log |
| 1.4.3.1 | 안전한 해시 저장 | bcrypt 비용 12와 임의 솔트로 변경 암호 저장. Argon2id는 현재 미사용 | 인증 상태 / admin_user |

### 추가 구현

| 영역 | 동작 |
| --- | --- |
| 보안 대시보드 | 전체 적재 기간, 원본 로그·위협·미확인 경보·활성 수집 대상 수, 최근 경보 8건, 위험도 분포, 저장된 서비스 상태, 수동 새로고침 |
| 접속 이력 | 관리자 전체/일반 사용자 본인의 최신 100건. 조회된 100건 내 아이디·IP 검색, 결과 필터 |
| 인증 상태 | 본인 계정·정책·현재 브라우저 세션, 남은 시간, bcrypt 메타데이터, 인증 결과·LOCK/PASSWORD_CHANGE 각각 최신 20건 |
| 관리자 계정 조회 | 인증 상태에서 다른 아이디 조회. 비활성·잠긴 계정 포함. 다른 계정을 선택해도 세션 카드는 현재 브라우저의 세션 |
| 화면 | 로그인 암호 표시 전환, 폼 오류·처리 중 상태, 라이트/다크/시스템 테마, 모바일 레이아웃, KST 시각 표시 |
| API 보호 | 인증 필요, 요청별 DB 트랜잭션, 사용자 지정 헤더·Origin 검사, 오류 시 롤백·DB 내부 오류 비노출, no-store 등 응답 헤더 |
| 쿠키·토큰 | HttpOnly·SameSite=Lax, COOKIE_SECURE 환경설정, 난수 토큰 발급·DB에는 SHA-256 토큰 해시만 저장. 비밀번호 해시에는 SHA-256을 사용하지 않음 |
| 정책 전달 | 로그인 직후에도 DB 정책 반환. 화면 문자 수를 서버와 맞추고 72바이트 조건 표시 |
| 실행·종료 | 백그라운드 Flask/Vite, 기본 0.0.0.0 네트워크 접속, IP 자동 감지·주소 표시, 로그·PID 기록, 포트 충돌·중복 실행 차단, 부분 실패 정리 |
| 데이터 적재 | 기존 기준 데이터 보존, COPY 데이터만 스테이징, 충돌 검사·외래키 순서·파티션 검증, 리허설 롤백 후 커밋, 시퀀스 진행값 동기화 |

상단의 ‘PostgreSQL 연결’ 문구는 실시간 독립 상태 모니터가 아닙니다. 실제 현재 접속은 `/api/health`로 확인합니다. 서비스 상태 카드는 DB에 저장된 스냅샷입니다.

## 2. 실행과 VM 이동

프로젝트 루트에서 실행합니다. 가상환경·의존성·`.env`·DB가 준비된 VM 복사본에서도 동일합니다.

```bash
cd /home/siem/siem-project
./start.sh
./stop.sh
```

`start.sh`는 기본 Flask 5000, Vite 5173을 사용합니다. 로컬 `http://127.0.0.1:5173/`와 감지한 네트워크 주소 `http://VM주소:5173/`를 출력합니다. IP 변경 시 다시 감지합니다. VM 네트워크와 방화벽에서 해당 포트로 접근할 수 있어야 합니다.

```bash
# 포트 변경 (API 프록시도 자동 적용)
./start.sh --backend-port 15000 --frontend-port 15174
# 로컬 접속만 허용
./start.sh --host 127.0.0.1
# 프로세스·포트·로그 확인
pgrep -af 'backend/app.py|vite/bin/vite.js'
ss -ltnp | grep -E ':5000|:5173'
cat .run/backend.json .run/frontend.json
tail -f .run/backend.log .run/frontend.log
# 프록시와 DB 접속 상태 확인
curl http://127.0.0.1:5173/api/health
```

`tail -f`에서 Ctrl+C는 로그 조회만 끝냅니다. 서버는 `stop.sh`로 종료합니다. 스크립트는 자신이 실행한 프로세스만 종료하며 PostgreSQL과 수동 실행한 서버는 종료하지 않습니다. 기존 서버가 포트를 쓰면 실행을 중단합니다. 패키지 설치·DB 생성·삭제·더미 적재도 자동 수행하지 않습니다.

Flask는 debug=False이므로 코드 변경은 재시작해야 적용됩니다. 스크립트 실행 서버는 stop → start, 수동 서버는 해당 터미널에서 Ctrl+C 후 재실행합니다. 개발·시연 서버이며 운영 배포 구성은 아닙니다.

VM은 완전히 종료한 뒤 `.vmx`, `.vmdk` 등 폴더 전체를 복사합니다. 복원 후 PostgreSQL 실행과 새 IP를 확인합니다. DB_HOST가 127.0.0.1이면 IP 변경과 무관하게 내부 통신을 유지합니다.

## 3. 화면에서 직접 검증하는 순서

| 시나리오 | 화면 조작 | 기대 결과 | DB 확인 절 |
| --- | --- | --- | --- |
| 정상 로그인 | 활성 테스트 계정으로 로그인 | 대시보드, 성공 이력·새 세션 | 5.2~5.4 |
| 해시 일치/불일치 | 정상 암호·틀린 암호로 각각 시도 | SUCCESS / FAIL·BAD_PASSWORD | 5.3, 5.7 |
| 실패·잠금 | 관리자 창을 유지하고 별도 브라우저에서 다른 테스트 계정의 암호를 정책 횟수만큼 틀림 | 실패 증가, 423 잠금, LOCK 이력 | 5.2~5.3, 5.6 |
| 잠금 해제 | 잠금 시간 경과 후 정상 암호 입력 | 로그인 허용·실패 0·잠금 시각 NULL | 5.2 |
| 세션 유지 | 새로고침·페이지 이동, 클릭·키보드 입력 | 로그인 유지·활동 시각 갱신 | 5.4 |
| 자동 만료 | 인증 상태 화면에서 아무 입력 없이 정책 시간만큼 대기 | 카운트다운 감소, 로그인 화면 이동·EXPIRED | 5.4~5.5 |
| 로그아웃 | 로그아웃 후 새로고침 | 로그인 화면·이전 세션 접근 차단 | 5.5 |
| 변경 거절 | 틀린 현재 암호, 확인 불일치, 약한 암호 입력 | 오류 안내, 비밀번호 변경 없음 | 5.6 |
| 비밀번호 변경 | 올바른 현재 암호·유효한 새 암호 입력 | 전체 세션 회수, 새 암호 재로그인, 변경 이력 | 5.5~5.7 |
| 권한 | 일반 계정으로 인증 상태·접속 이력 조회 | 본인 정보만 제공, 타 계정 API 요청 403 | 6절 |

더미 계정 ID는 admin(관리자), analyst01(분석가), viewer01(조회자) 등이 있습니다. 초기 암호는 `dummy_data/README.md`를 참고하고, 변경했다면 변경한 암호를 사용합니다. 잠금 시연은 관리자 본인이 아닌 별도 테스트 계정으로 수행하세요. 로그인·실패·로그아웃·변경 시연은 실제 DB에 이력을 남깁니다.

자동 상태 조회는 15초마다 수행되며 활동 시간을 연장하지 않습니다. 클릭·키보드 활동 갱신 요청은 최대 30초 간격입니다. 페이지 이동과 일부 API 요청도 활동입니다. 마우스 이동만으로는 활동 갱신하지 않습니다. 만료 후 브라우저 상태 확인은 일반적으로 최대 약 15초가 걸리지만 비활성 탭의 타이머 제한·네트워크 상태에 따라 지연될 수 있습니다. 서버는 만료 후 다음 보호 API 요청을 차단합니다.

## 4. DB 조회 준비

DBeaver·pgAdmin의 SQL 편집기 또는 psql로 **프로젝트 `.env`에 설정한 DB**에 연결합니다. DB 접속 암호와 웹 로그인 암호는 별개입니다. 암호를 SQL이나 명령행에 넣지 마세요. psql 예시의 사용자·DB 이름은 실제 설정에 맞춥니다.

```bash
psql -h 127.0.0.1 -p 5432 -U siem -d siem -W
```

아래 SQL은 모두 조회용입니다. 예시 아이디 `'analyst01'`을 확인할 계정으로 바꿉니다. DB 도구 자체는 애플리케이션의 ADMIN/VIEWER 권한과 별개로 DB 계정 권한을 사용합니다.

시각을 KST로 보고 읽기 전용 트랜잭션에서 확인하려면:

```sql
BEGIN READ ONLY;
SET LOCAL TIME ZONE 'Asia/Seoul';
-- 아래 SELECT를 실행
ROLLBACK;
```

GUI에서 자동 커밋이 꺼져 있으면 조회 후 트랜잭션을 종료하세요. 장시간 관찰할 때는 매번 새 쿼리를 실행하거나 psql의 `\watch 2`를 사용합니다. 아래 상태 판정은 트랜잭션 시작 시각에 고정되는 now() 대신 statement_timestamp()를 사용합니다.

## 5. 기능별 DB 검증 SQL

### 5.1 접속 정보와 인증 정책

```sql
SELECT current_database() AS database_name,
       current_user AS database_user,
       inet_server_addr() AS server_address,
       inet_server_port() AS server_port,
       statement_timestamp() AS checked_at;
```

```sql
SELECT setting_key, setting_value, description, updated_at
FROM public.system_setting
WHERE setting_key IN ('auth.lock_fail_count', 'auth.lock_minutes',
                      'auth.session_idle_min', 'auth.password_min_length')
ORDER BY setting_key;
```

| 정책 키 | 의미 | 코드 기본값 |
| --- | --- | ---: |
| auth.lock_fail_count | 잠금에 도달하는 연속 실패 횟수 | 5회 |
| auth.lock_minutes | 잠금 지속 시간 | 15분 |
| auth.session_idle_min | 미사용 허용 시간 | 30분 |
| auth.password_min_length | 변경 암호 최소 문자 수 | 10자 |

유효한 DB 값이 있으면 기본값보다 우선합니다. 서버는 정수로 변환 가능한 값을 최소 1로 보정하며 누락·변환 실패 시 기본값을 사용합니다. 복잡성 조합과 72바이트 제한은 현재 코드의 고정 규칙입니다.

### 5.2 계정·실패 횟수·잠금 상태

```sql
SELECT user_id, login_id, display_name, role, is_active,
       failed_login_count, locked_until,
       COALESCE(locked_until > statement_timestamp(), false) AS is_locked,
       GREATEST(COALESCE(locked_until - statement_timestamp(), interval '0'),
                interval '0') AS lock_remaining,
       last_login_at, password_changed_at, updated_at
FROM public.admin_user
WHERE login_id = 'analyst01';
```

실패마다 횟수가 증가하고 임계값에 도달하면 locked_until이 미래로 설정됩니다. 잠김 상태의 재시도는 ACCOUNT_LOCKED로 기록되며 횟수를 계속 늘리지 않습니다. 정상 로그인하면 실패 횟수 0·locked_until NULL이 됩니다.

시간이 지나면 `is_locked=false`가 되지만, **배치가 locked_until을 즉시 NULL로 지우는 구조는 아닙니다.** 다음 로그인 요청에서 경과를 판단합니다. 따라서 과거 시각이 남았다는 이유만으로 잠김 상태라고 판단하지 마세요. 계정 잠금은 로그인 시도를 제한하며 이미 발급된 다른 세션을 자동 폐기하는 기능은 아닙니다.

### 5.3 로그인 성공·실패·잠금·없는 계정 시도

```sql
SELECT history_id, input_login_id, user_id, client_ip,
       result, fail_reason, created_at
FROM public.login_history
WHERE input_login_id = 'analyst01'
ORDER BY created_at DESC, history_id DESC
LIMIT 50;
```

| result / fail_reason | 의미 |
| --- | --- |
| SUCCESS / NULL | 암호 검증 성공·세션 발급 |
| FAIL / BAD_PASSWORD | 암호 불일치 등 암호 검증 실패 |
| FAIL / NO_USER | 존재하지 않는 아이디, user_id는 NULL |
| FAIL / INACTIVE | 비활성 계정 |
| LOCKED / BAD_PASSWORD | 잘못된 암호로 잠금 임계값에 도달 |
| LOCKED / ACCOUNT_LOCKED | 잠금 시간 내 재시도 |
| LOGOUT / NULL | 로그아웃 |
| EXPIRED / NULL | 세션 만료·비활성 상태로 접근 차단 |

없는 계정은 admin_user와 INNER JOIN하면 이력이 빠집니다. `input_login_id`로 직접 조회해야 확인할 수 있습니다. 비밀번호 입력값은 이 테이블에 저장하지 않습니다.

### 5.4 세션 생성·활동·만료 예정 시각

아래 정책 계산은 현재 DB의 정상 정수 설정을 기준으로 하며, 값이 없으면 30분을 사용합니다.

```sql
WITH policy AS (
    SELECT GREATEST(1, COALESCE(
        (SELECT (setting_value #>> '{}')::integer
         FROM public.system_setting
         WHERE setting_key = 'auth.session_idle_min'), 30)) AS idle_minutes
), sessions AS (
    SELECT s.session_id, u.login_id, u.is_active,
           s.client_ip, s.created_at, s.last_activity_at,
           s.expires_at, s.revoked_at, p.idle_minutes,
           LEAST(s.expires_at,
                 s.last_activity_at + make_interval(mins => p.idle_minutes)) AS idle_deadline
    FROM public.admin_session s
    JOIN public.admin_user u ON u.user_id = s.user_id
    CROSS JOIN policy p
    WHERE u.login_id = 'analyst01'
)
SELECT *,
       CASE WHEN revoked_at IS NOT NULL THEN '무효화됨'
            WHEN NOT is_active THEN '비활성 계정'
            WHEN idle_deadline <= statement_timestamp() THEN '만료됨'
            ELSE '유효함' END AS session_state,
       CASE WHEN revoked_at IS NOT NULL OR NOT is_active THEN interval '0'
            ELSE GREATEST(idle_deadline - statement_timestamp(), interval '0')
       END AS remaining_time
FROM sessions
ORDER BY created_at DESC, session_id DESC
LIMIT 20;
```

화면의 현재 브라우저 세션과 DB의 최신 세션은 다를 수 있습니다. 여러 브라우저가 로그인했다면 session_id·created_at·client_ip를 함께 비교하세요. 현재 토큰은 HttpOnly 쿠키에 있고 API는 session_id를 표시하지 않으므로, 토큰을 꺼내 비교하지 말고 로그인 직후 생성 시각으로 구분합니다.

상태 자동 조회 중에는 last_activity_at이 유지되고, 실제 입력·페이지 이동 시 갱신됩니다. expires_at은 활동에 따라 연장되므로 고정 절대 수명이 아닙니다. 현재 정책이 변경되었다면 실제 만료 판정은 `LEAST(expires_at, 마지막 활동 + 현재 정책)`입니다.

### 5.5 로그아웃·자동 만료·전체 세션 회수

```sql
SELECT s.session_id, u.login_id, s.created_at, s.last_activity_at,
       s.expires_at, s.revoked_at
FROM public.admin_session s
JOIN public.admin_user u ON u.user_id = s.user_id
WHERE u.login_id = 'analyst01'
ORDER BY s.created_at DESC, s.session_id DESC
LIMIT 20;
```

```sql
SELECT history_id, input_login_id, result, created_at
FROM public.login_history
WHERE input_login_id = 'analyst01'
  AND result IN ('LOGOUT', 'EXPIRED')
ORDER BY created_at DESC, history_id DESC
LIMIT 30;
```

로그아웃은 해당 세션을 무효화하고 LOGOUT을 기록합니다. 미사용 만료는 만료 후 **보호 API 요청이 들어왔을 때** revoked_at과 EXPIRED를 기록합니다. 브라우저를 닫았거나 서버가 중단되어 요청이 없으면, 시각상 이미 만료되었더라도 revoked_at·EXPIRED가 즉시 기록되지 않을 수 있습니다.

비밀번호 변경은 그 사용자의 `revoked_at IS NULL`인 모든 세션을 무효화합니다. 각 세션에 LOGOUT을 별도로 기록하지는 않습니다. 따라서 무효화 원인은 아래 관리자 감사 이력과 함께 판단하세요.

### 5.6 관리자 감사 이력·비밀번호 변경 시각

```sql
SELECT a.audit_id, u.login_id, a.menu, a.action,
       a.target_table, a.target_id, a.summary, a.client_ip, a.created_at
FROM public.admin_audit_log a
LEFT JOIN public.admin_user u ON u.user_id = a.user_id
WHERE u.login_id = 'analyst01'
  AND a.action IN ('LOCK', 'PASSWORD_CHANGE')
ORDER BY a.created_at DESC, a.audit_id DESC
LIMIT 50;
```

```sql
SELECT login_id, password_changed_at, updated_at, last_login_at
FROM public.admin_user
WHERE login_id = 'analyst01';
```

변경 전에 시각을 기록하고 화면에서 변경한 뒤 다시 조회합니다. 현재 구현이 기록하는 LOCK과 PASSWORD_CHANGE의 user_id는 대상 계정 본인입니다. 비밀번호 변경 summary에는 평문·해시가 없습니다. 실패한 변경은 PASSWORD_CHANGE를 만들지 않고 password_changed_at도 갱신하지 않습니다. 다만 인증에 따른 세션 활동 시각 갱신은 일어날 수 있습니다.

### 5.7 bcrypt 형식·비용·솔트 포함 여부를 원문 없이 확인

```sql
SELECT login_id,
       CASE WHEN password_hash ~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$'
            THEN 'bcrypt' ELSE '확인 필요' END AS algorithm,
       CASE WHEN password_hash ~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$'
            THEN split_part(password_hash, '$', 3)::integer
            ELSE NULL END AS bcrypt_cost,
       length(password_hash) AS stored_length,
       password_hash ~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' AS bcrypt_format_valid,
       password_changed_at
FROM public.admin_user
WHERE login_id = 'analyst01';
```

bcrypt 문자열은 일반적으로 60자로, 식별자·비용·22자 솔트 표현·31자 검증값을 포함합니다. **새 비밀번호 변경에는 비용 12**를 사용합니다. 초기 데이터의 비용은 위 SQL로 확인하세요. 테스트 코드의 비용 4는 속도 확보용이며 실제 변경 처리와 다릅니다.

형식 확인만으로 입력 비밀번호의 일치를 증명할 수는 없습니다. 현재 앱은 Argon2id 대신 bcrypt로 검증합니다. 단독 SHA-256은 세션 토큰 보관용이며 비밀번호 보관에는 사용하지 않습니다.

**비밀번호 일치를 직접 확인하려면** SQL 확장 설치 없이 기존 검증 함수를 사용할 수 있습니다. 다음 명령은 DB를 변경하지 않고 입력 문자도 표시하지 않습니다. 프로젝트 루트에서 실행합니다.

```bash
PYTHONPATH=backend .venv/bin/python - <<'PY'
from getpass import getpass
from config import connect
from security import check_password

login_id = input('확인할 아이디: ').strip()
password = getpass('확인할 비밀번호(입력 비표시): ')
with connect() as connection:
    connection.execute('SET TRANSACTION READ ONLY')
    account = connection.execute(
        'SELECT password_hash FROM public.admin_user WHERE login_id=%s',
        (login_id,),
    ).fetchone()
    if account is None:
        print('해당 계정 없음')
    else:
        print('일치' if check_password(password, account['password_hash']) else '불일치')
PY
```

위 명령은 읽기 전용 해시 일치 검사이며 로그인 API를 거치지 않습니다. 계정 활성 여부·잠금은 판정하지 않고 세션·인증 이력·실패 횟수도 생성하거나 변경하지 않습니다. 실제 인증 동작은 브라우저에서 확인하세요.

### 5.8 세션 토큰의 저장 형식

```sql
SELECT s.session_id, u.login_id,
       length(s.token_hash) AS token_hash_length,
       s.token_hash ~ '^[0-9a-f]{64}$' AS sha256_format_valid,
       s.created_at, s.revoked_at
FROM public.admin_session s
JOIN public.admin_user u ON u.user_id = s.user_id
WHERE u.login_id = 'analyst01'
ORDER BY s.created_at DESC, s.session_id DESC
LIMIT 20;
```

DB에는 64자리 SHA-256 토큰 해시가 저장됩니다. 이 SQL은 값 자체를 반환하지 않습니다. HttpOnly·SameSite는 DB 속성이 아니므로 브라우저 개발자 도구의 쿠키 설정에서 확인합니다. HTTP 시연은 COOKIE_SECURE=false, HTTPS 운영은 true로 설정합니다.

### 5.9 대시보드 건수를 DB와 비교

```sql
SELECT (SELECT count(*) FROM public.raw_log) AS logs,
       (SELECT count(*) FROM public.threat_event) AS threats,
       (SELECT count(*) FROM public.alert WHERE status = 'NEW') AS new_alerts,
       (SELECT count(*) FROM public.collect_target
        WHERE deleted_at IS NULL AND is_active) AS active_targets;
```

```sql
SELECT severity, count(*) AS alert_count
FROM public.alert GROUP BY severity ORDER BY severity;
```

```sql
SELECT a.alert_no, a.title, a.severity, a.status,
       t.source_ip, a.created_at
FROM public.alert a
JOIN public.threat_event t ON t.threat_id = a.threat_id
ORDER BY a.created_at DESC
LIMIT 8;
```

```sql
SELECT min(received_at) AS period_start, max(received_at) AS period_end
FROM public.raw_log;
```

```sql
SELECT service_code, name, status, message, last_heartbeat_at
FROM public.service_status ORDER BY service_code;
```

### 5.10 데이터 건수·파티션

```sql
SELECT 'admin_user' AS table_name, count(*) AS row_count FROM public.admin_user
UNION ALL SELECT 'admin_session', count(*) FROM public.admin_session
UNION ALL SELECT 'login_history', count(*) FROM public.login_history
UNION ALL SELECT 'admin_audit_log', count(*) FROM public.admin_audit_log
UNION ALL SELECT 'collect_target', count(*) FROM public.collect_target
UNION ALL SELECT 'collect_job', count(*) FROM public.collect_job
UNION ALL SELECT 'raw_log', count(*) FROM public.raw_log
UNION ALL SELECT 'parse_result', count(*) FROM public.parse_result
UNION ALL SELECT 'normalized_event', count(*) FROM public.normalized_event
UNION ALL SELECT 'threat_event', count(*) FROM public.threat_event
UNION ALL SELECT 'threat_event_link', count(*) FROM public.threat_event_link
UNION ALL SELECT 'alert', count(*) FROM public.alert;
```

```sql
SELECT c.relname AS partition_name, p.relname AS parent_name,
       pg_get_expr(c.relpartbound, c.oid) AS partition_bounds
FROM pg_inherits i
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_class p ON p.oid = i.inhparent
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
ORDER BY parent_name, partition_name;
```

```sql
SELECT tableoid::regclass AS actual_partition, count(*) AS row_count
FROM public.raw_log GROUP BY tableoid ORDER BY actual_partition;
```

부모 테이블의 count에는 자식 파티션 행이 포함되므로 둘을 합산하지 마세요. 더미 적재 직후 주요 건수는 관리자 6, 수집 대상 9, 수집 작업 86, 원본 로그 3,311, 파싱 결과 3,312, 정규화 3,259, 위협 19, 경보 19입니다. 세션·인증 이력은 시연 조작으로 증가합니다.

### 5.11 외래키가 강제하지 않는 논리 참조도 확인

```sql
SELECT 'normalized_event_to_raw_log' AS relation_name, count(*) AS missing_count
FROM public.normalized_event n
WHERE NOT EXISTS (SELECT 1 FROM public.raw_log r WHERE r.raw_log_id = n.raw_log_id)
UNION ALL
SELECT 'parse_result_to_raw_log', count(*) FROM public.parse_result p
WHERE NOT EXISTS (SELECT 1 FROM public.raw_log r WHERE r.raw_log_id = p.raw_log_id)
UNION ALL
SELECT 'threat_link_to_normalized_event', count(*) FROM public.threat_event_link l
WHERE NOT EXISTS (SELECT 1 FROM public.normalized_event n WHERE n.event_id = l.event_id);
```

이번 적재 검증에서는 모두 0건이었습니다. SQL은 논리 ID의 참조 대상 존재 여부를 확인합니다.

## 6. API 목록

| 메서드 | 경로 | 내용 |
| --- | --- | --- |
| GET | /api/health | DB 연결 확인(인증 불필요) |
| POST | /api/auth/login | 로그인·실패·잠금·세션·적용 정책 |
| GET | /api/auth/me | 세션 확인·활동 갱신 |
| GET | /api/auth/status | 활동을 갱신하지 않는 상태 확인 |
| GET | /api/auth/security | 인증 상태. ADMIN만 ?login_id=로 다른 계정 조회 |
| POST | /api/auth/activity | 입력 조작에 따른 세션 연장 |
| POST | /api/auth/logout | 세션 무효화 |
| POST | /api/auth/password | 현재·새·확인 비밀번호 검증 및 변경 |
| GET | /api/auth/history | 역할별 인증 이력 |
| GET | /api/dashboard | DB 집계·최근 경보·서비스 정보 |

POST에는 JSON과 `X-SIEM-Request: 1`이 필요합니다. Origin이 있으면 동일 출처를 요구합니다. API 응답에 비밀번호·해시 원문·세션 토큰을 포함하지 않습니다. 로그인 토큰은 HttpOnly 쿠키로 설정합니다.

## 7. 더미 데이터 적재와 보존

- `database/import_dummy.py`: 빈 public 스키마에만 전체 덤프 적용. 테이블이 있으면 중단.
- `database/append_dummy.py`: 기존 테이블에 부족한 데이터 추가. 기본 실행은 전체 리허설과 ROLLBACK, `--apply`는 검사 후 COMMIT.
- 기존 기준 데이터 33행을 유지하고 같은 키의 기준값을 덮어쓰지 않습니다. 다른 테이블의 같은 키·다른 내용은 중단합니다. 자료형·CHECK·고유키·외래키·기존 월별 파티션을 검증합니다.
- SERIALIZABLE·advisory lock·테이블 잠금을 사용합니다. 제약조건을 비활성화하지 않습니다. 의존 순서로 INSERT하고 시퀀스는 트랜잭션에 포함되는 RESTART로 동기화합니다.
- 기존 DB 삭제·초기화는 수행하지 않습니다. VM 복사 후 재적재는 불필요합니다. 시연으로 내용이 달라진 행은 충돌로 중단할 수 있으므로 무조건 재적재하지 마세요.

```bash
# 리허설만 수행
.venv/bin/python database/append_dummy.py
# 필요성과 충돌 검사 결과 확인 후 실제 적재
.venv/bin/python database/append_dummy.py --apply
```

실제 적재에서 원본·파싱·정규화·위협·근거 링크의 정합성, 기준 33행의 모든 컬럼 보존, 오류 주입 시 전체 롤백을 확인했습니다. 덤프와 다른 기존 SSH 예외·LOW 경보 정책 등은 유지했습니다.

## 8. 테스트 결과와 한계

| 항목 | 최근 검증 결과 |
| --- | --- |
| PostgreSQL 인증 통합 | 15건 통과 |
| 보안 함수·API 경계 | 8건 통과 |
| 전체 unittest | 23건 통과, 실패 0, 건너뜀 0 |
| React lint·build | 통과 |
| 실제 데이터 로그인·대시보드 API | 통과 |
| 스크립트 실행·HTTP 응답·중복/충돌 차단·종료 | 통과 |
| 브라우저 자동 테스트 | libatk-1.0.so.0 누락으로 Chromium 시작 전 실패, 미완료 |

```bash
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v
# frontend에서
npm run lint
npm run build
# 루트에서. 브라우저 시스템 의존성이 준비된 환경에서 실행
.venv/bin/python backend/tests/browser_check.py
```

unittest는 실제 PostgreSQL의 TEMP 테이블에서 검증하며 public을 변경하지 않고 롤백합니다. DB 불통 시 통합 테스트가 건너뛰어지므로 통과로 간주하면 안 됩니다. 브라우저 스크립트는 실제 DB에 로그인·로그아웃 이력을 남깁니다.

별도 `WBS` 시트의 수집기·대상 CRUD·파일 업로드·원본 검색·파싱/정규화 엔진·탐지 엔진/규칙 관리·위험도 재정의 승인·경보 처리/오탐 관리·설정 변경 화면·집계 작업/전체 대시보드·PDF/CSV 생성은 완전히 구현하지 않았습니다. DB의 더미 이력과 사전 계산된 탐지 결과는 해당 기능의 동작 증명이 아닙니다.

## 9. 주요 파일

| 파일 | 역할 |
| --- | --- |
| frontend/src/App.jsx / App.css / index.css | 로그인·대시보드·이력·비밀번호 변경·인증 상태 화면과 스타일 |
| frontend/vite.config.js | React 설정·API 프록시·SIEM_BACKEND_PORT 지원 |
| backend/app.py | Flask API·인증·세션·트랜잭션 |
| backend/security.py | bcrypt·비밀번호 정책·토큰 생성·SHA-256 |
| backend/config.py | .env 로드와 기존 connect() |
| backend/tests/test_auth.py | 실DB 인증·상태·권한·세션·변경 테스트 |
| backend/tests/test_api.py / test_security.py | API 경계·보안 함수 |
| backend/tests/browser_check.py | Playwright 사용자 흐름 |
| database/import_dummy.py / append_dummy.py | 최초/추가 적재 |
| start.sh / stop.sh / scripts/manage.py | 개발·시연 서버 실행·종료 |
| .run/ | Git 제외 PID 식별 정보·로그 |
| backend/VALIDATION.md | 과거 실행 기록·오류·테이블별 적재 건수 |
| backend/WBS_AUTH_IMPLEMENTATION.md | WBS와 구현·테스트 대응표 |

## 10. 이 문서의 검증 기록

문서에 포함된 SELECT/CTE SQL **20개를 기존 config.connect()로 실제 PostgreSQL에 연결해 읽기 전용 트랜잭션에서 실행**했고 모두 성공했습니다. 결과 행 수만 확인하고 비밀번호·해시 원문·토큰은 출력하지 않았습니다. 완료 후 ROLLBACK했으며 데이터 변경은 없습니다. 8절의 애플리케이션 테스트 결과는 앞선 구현 검증 기록이며, 이번 문서 작성에서 해당 전체 테스트를 재실행한 것은 아닙니다.


## 로그인 계정 잠금 시 해제 쿼리
UPDATE public.admin_user
SET failed_login_count = 0,
    locked_until = NULL,
    updated_at = statement_timestamp()
WHERE login_id = '계정명'
RETURNING login_id, failed_login_count, locked_until;


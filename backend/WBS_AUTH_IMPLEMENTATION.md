# WBS 인증 관리 구현 대응표

기준: `docs/경보기_SIEM_WBS_인증테이블_연계.xlsx`의 `WBS(기능 상세)` 시트.
이 시트의 범위는 인증 관리(WBS 1.1–1.4)입니다.

| WBS | 기능 | 구현·검증 내용 |
| --- | --- | --- |
| 1.1.1.1 | ID/PW 로그인 | 로그인 폼, 대시보드 이동, 오류 안내, 마지막 로그인 시각 |
| 1.1.1.2 | 해시 검증 | bcrypt, 평문 저장·로그 기록 금지, 72바이트 제한 |
| 1.1.2.1 | 실패 횟수 | 계정 행 잠금, 실패 증가, 성공 초기화, 인증 이력 |
| 1.1.2.2 | 로그인 제한 | auth.lock_fail_count·auth.lock_minutes, 자동 해제, LOCK 감사 이력 |
| 1.2.1 | 로그아웃 | revoked_at, 쿠키 삭제, LOGOUT 이력, 이전 쿠키 차단 |
| 1.3.1 | 세션 유지 | 난수 토큰·DB 토큰 해시, 페이지 전환 검사, 활동 갱신 |
| 1.3.2 | 세션 만료 | auth.session_idle_min, EXPIRED 이력, 만료 안내, 로그인 이동 |
| 1.4.1.1 | 복잡성 | auth.password_min_length, 영문·숫자·특수문자 조합 |
| 1.4.2.1 | 현재 암호 확인 | 변경 전에 bcrypt 검증, 실패 시 변경 불가 |
| 1.4.2.2 | 신규 암호 변경 | 확인 일치·동일 암호 금지, 해시·변경 시각·감사 이력, 전체 세션 회수 |
| 1.4.3.1 | 해시 저장 | bcrypt 비용 12·임의 솔트, 평문 미기록 |

## API

| 메서드·경로 | 용도 |
| --- | --- |
| GET /api/health | DB 연결 상태 |
| POST /api/auth/login | 인증·잠금·세션 생성 |
| GET /api/auth/me | 세션 검사·활동 갱신 |
| GET /api/auth/status | 활동을 갱신하지 않는 세션 상태 확인 |
| POST /api/auth/activity | 사용자 활동에 따른 세션 연장 |
| POST /api/auth/logout | 세션 회수·로그아웃 |
| POST /api/auth/password | 현재/새/확인 암호 검증·변경·전체 세션 회수 |
| GET /api/auth/history | 관리자 전체/일반 사용자 본인 인증 이력 최신 100건 |
| GET /api/dashboard | 전체 더미 기간 로그·위협·경보·수집 대상·서비스 스냅샷 |

POST 요청은 JSON과 `X-SIEM-Request: 1` 헤더가 필요합니다. Vite의 동일 출처 프록시를 사용하며 다른 Origin의 요청을 차단합니다. 쿠키는 HttpOnly·SameSite=Lax입니다. 운영 HTTPS에서는 COOKIE_SECURE=true를 설정합니다. 토큰 해시에 SHA-256을 쓰고 비밀번호 해시에 bcrypt를 사용합니다.

상태 확인은 미사용 시간을 연장하지 않습니다. 클릭·키보드 활동 요청은 최대 30초 간격이며 페이지 이동과 API 조회도 활동으로 처리합니다. 상태는 15초마다 확인하며, 만료 후 다음 확인 시 로그인 화면으로 이동합니다.

실제 덤프의 login_history는 엑셀의 event_type 대신 result·fail_reason을 사용합니다. 비밀번호 최소 길이 정책은 기존 auth.password_min_length를 사용합니다. 잠금·세션은 실제 현재 시각을 기준으로 판단합니다.

대시보드는 로그인 후 더미 데이터 확인을 위한 읽기 전용 화면입니다. 실시간 수집·파싱·탐지·경보 처리·보고서 생성은 이 인증 WBS의 범위에 포함하지 않습니다.

## 테스트

보안 함수 3건과 DB 없는 API 경계 테스트 5건, 실제 PostgreSQL 인증 통합 테스트 12건을 제공합니다. 통합 테스트는 임시 테이블을 사용하고 종료 시 롤백하여 public 데이터를 수정하지 않습니다. DB 연결이 불가능하면 통합 테스트가 건너뛰어지며 이를 통과로 보지 않습니다.

브라우저 테스트는 로그인·새로고침·이력 필터·비밀번호 오류·테마·390px 모바일·로그아웃을 확인합니다. 원래 비밀번호는 바꾸지 않으며 로그인·로그아웃 이력만 실제 DB에 남깁니다. 실행 방법은 루트 README를 참고하세요.

현재 docs 디렉터리는 쓰기 권한이 없어 이 구현 문서를 backend에 보관합니다.


## 2026-11-16 원본 엑셀 재대조 및 보완

`docs/경보기_SIEM_WBS_인증테이블_연계.xlsx`를 ZIP/XML로 직접 읽어 `WBS(기능 상세)` 시트의 A·I·J·K·N~Q열을 대조했습니다. 이 시트의 실질 요구사항은 5~25행이며, 말단 기능은 11개입니다. 시트의 담당 열에 있는 ‘완료’와 진척률 0%는 코드 검증의 근거로 사용하지 않았습니다.

| WBS | 원본 행 | 구현 근거 | 실제 PostgreSQL 테스트 근거 |
| --- | ---: | --- | --- |
| 1.1.1.1 | 8 | React Login, POST /api/auth/login, last_login_at 갱신 | test_login_cookie_hash_and_refresh, test_unknown_and_inactive_accounts |
| 1.1.1.2 | 9 | security.check_password의 bcrypt 검증 | test_bcrypt_verification_and_salt, test_login_cookie_hash_and_refresh |
| 1.1.2.1 | 11 | 실패 횟수·login_history 저장, 성공 초기화 | test_success_resets_failures, test_failure_lock_and_automatic_unlock |
| 1.1.2.2 | 12 | DB 정책 기반 locked_until, LOCK 관리자 감사 기록 | test_failure_lock_and_automatic_unlock |
| 1.2.1 | 14 | revoked_at·쿠키 삭제·LOGOUT 기록, React 로그인 화면 전환 | test_logout_revokes_old_cookie |
| 1.3.1 | 16 | auth/me·auth/status·auth/activity, React navigate·상태 확인 | test_login_cookie_hash_and_refresh, test_user_activity_renews_session, test_absolute_expiry_and_forged_session |
| 1.3.2 | 17 | 마지막 활동·만료시각 검사, EXPIRED 기록, React 만료 안내 | test_idle_expiry_is_recorded_once_and_status_does_not_extend |
| 1.4.1.1 | 20 | DB 최소 길이·문자 조합·72바이트 제한, React 실시간 조건 표시 | test_login_returns_database_password_policy_and_change_enforces_it, test_policy_reports_missing_requirements |
| 1.4.2.1 | 22 | 변경 전 현재 비밀번호 bcrypt 확인 | test_password_validation_and_no_plaintext_audit |
| 1.4.2.2 | 23 | 새 암호·확인 일치·정책 검증, bcrypt 저장, PASSWORD_CHANGE 기록 | test_password_validation_and_no_plaintext_audit |
| 1.4.3.1 | 25 | bcrypt 비용 12·솔트, 공개 응답에서 평문·해시 제외 | test_password_validation_and_no_plaintext_audit, test_login_cookie_hash_and_refresh |

보안 함수 테스트 두 항목은 PostgreSQL 없이 실행하며 나머지는 실DB 임시 테이블을 사용합니다. React 화면 전환은 코드 대조 근거이며 브라우저 자동화 통과를 뜻하지 않습니다.

### 이번에 보완한 미흡 사항

1. 로그인 응답에 DB 인증 정책을 포함했습니다. 이전에는 최초 로그인 직후 비밀번호 변경 화면이 상태 조회 주기(15초)까지 기본 최소 길이 10자를 표시할 수 있었습니다. 이제 로그인과 상태 조회가 같은 정책을 전달합니다.
2. React의 비밀번호 길이를 UTF-16 길이 대신 유니코드 코드포인트 수로 계산해 Python 서버의 길이 검사와 일치시켰습니다. bcrypt UTF-8 72바이트 제한도 화면 체크리스트에 표시합니다. 서버에서 최종 검증합니다.
3. 최소 길이를 16자로 바꾼 임시 DB 정책으로 로그인 응답과 상태 응답의 정책 일치, 짧은 비밀번호·72바이트 초과 비밀번호의 변경 거절, 기존 해시·감사 이력 보존을 검증하는 통합 테스트를 추가했습니다. public 정책은 변경하지 않았습니다.

이번 재검토에서 위 11개 말단 기능의 누락된 API·화면은 없었습니다. 기본 구현에 있던 정책 표시·문자 길이 일치 문제를 보완한 것이며, SIEM 전체 개발 완료로 판정하지 않습니다.

### 별도 시트의 전체 프로젝트 범위

같은 파일의 `WBS` 시트에는 다음 개발 계획도 있습니다. 이들은 지정한 `WBS(기능 상세)` 시트의 인증 범위를 넘어가며, 현재 저장소에는 완전한 구현이 없습니다.

- 3.3~3.5: 실제 로그 수집기, 수집 대상 관리·파일 업로드·원본 로그 조회, 파싱·정규화 엔진
- 3.6~3.8: 탐지 엔진·규칙 관리, 이벤트 분석·위험 등급 재정의, 경보 처리·오탐 관리
- 3.9: 시스템 설정 변경 및 관리자 감사 이력 조회 화면(인증 내부의 설정 읽기·감사 기록은 구현됨)
- 3.10: 시간대 집계·사용자 환경설정 기반 전체 대시보드(현재는 더미 데이터 전체 기간의 읽기 전용 요약)
- 3.11: PDF·CSV 보고서 생성

### 실행 환경과 인수 검증

전체 unittest 20건(실DB 인증 12건·보안/API 8건) 통과, 실패 0·건너뜀 0. 프론트 lint·build 통과. Playwright는 Chromium 실행에 필요한 `libatk-1.0.so.0` 부재로 브라우저 시작 전에 실패했습니다. 신규 패키지 설치 없이 종료했으며 브라우저 인수 검증 완료로 표시하지 않습니다.

실행 중인 사용자 React·Flask 프로세스는 종료하거나 재시작하지 않았습니다. Vite는 파일 변경을 반영하지만 현재 Flask 실행은 debug=False이므로 새 로그인 응답의 policy 적용에는 사용자가 Flask를 재시작해야 합니다. 새 코드의 백엔드 동작은 별도 unittest 프로세스에서 검증했습니다.


## 인증 상태 화면 추가 (2026-11-16)

왼쪽 ‘인증 상태’ 메뉴와 `GET /api/auth/security`를 추가했습니다. 인증된 사용자는 본인, ADMIN은 `?login_id=`로 다른 계정도 조회할 수 있습니다. 비활성·잠김 계정도 관리자가 조회할 수 있습니다. 조회 대상과 관계없이 세션 카드는 현재 로그인한 브라우저의 세션입니다.

- 계정: 아이디·역할·활성 여부, 연속 실패 횟수, 현재 잠금 여부와 해제 예정 시각, 마지막 로그인 시각
- 정책: DB에서 읽은 잠금 횟수·제한 시간·세션 미사용 시간·비밀번호 최소 길이
- 세션: 생성·마지막 활동·저장 만료·실제 미사용 만료 예정 시각 및 초 단위 남은 시간
- 저장 방식: 실제 저장 해시의 bcrypt 형식, 비용, 솔트 포함 여부, 검증 함수. 원문 해시·솔트 값·비밀번호·토큰은 API에도 반환하지 않음. 형식 확인은 암호 일치 검사와 구분하여 안내
- 증빙: 해당 계정의 최신 인증 결과 20건 및 LOCK·PASSWORD_CHANGE 관리자 감사 이력 20건

상태는 15초마다 자동 조회하며 `/api/auth/security`와 `/api/auth/status`는 활동 시간을 연장하지 않습니다. 남은 시간은 서버 시각으로 보정하여 표시합니다. 실제 클릭·키보드 입력은 기존 활동 갱신 정책을 따릅니다. 입력 없이 대기하면 만료 후 다음 상태 확인에서 로그인 화면으로 이동하며, 이후 접속 이력에서 EXPIRED 시각을 볼 수 있습니다. 자동 해제는 시간이 지나면 잠금 상태가 해제되고 다음 로그인 시 실패 횟수가 재설정되는 방식입니다.

사용자 테스트 순서:

1. 관리자 계정으로 로그인해 인증 상태를 엽니다.
2. 다른 브라우저(또는 시크릿 창)에서 테스트 전용 다른 계정의 비밀번호를 틀리게 입력합니다. 관리자 화면에서 그 아이디를 조회하면 실패 횟수·잠금 시각·감사 이력을 확인할 수 있습니다. 관리자 본인 계정을 잠그지 않도록 다른 테스트 계정을 사용합니다.
3. 본인 세션은 아무 입력 없이 대기해 마지막 활동 시각이 유지되는지, 남은 시간이 감소하는지, 만료 후 로그인 화면으로 이동하는지 확인합니다. 재로그인 후 EXPIRED 이력을 확인합니다.
4. 비밀번호 변경 후 다시 로그인하면 변경 시각·PASSWORD_CHANGE 이력과 bcrypt 형식을 확인할 수 있습니다. 성공 로그인은 bcrypt 일치 검증의 결과이며 실패 로그인은 인증 결과·사유로 확인합니다.

통합 테스트 3건 추가: 메타데이터·비밀값 비노출·조회 시 미연장·만료 차단, 관리자 타 계정 잠금/감사 조회, 일반 사용자 타 계정 조회 금지. 전체 unittest는 23건(실DB 15·보안/API 8) 통과했습니다. 브라우저 검증 스크립트에도 새 메뉴 확인을 추가했지만 Chromium 시스템 라이브러리 누락으로 실브라우저 자동화는 미검증입니다. 실행 중 서버는 재시작하지 않았으므로 새 API를 사용하려면 사용자 세션에서 Flask 재시작이 필요합니다.

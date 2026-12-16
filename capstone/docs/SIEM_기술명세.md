# 경보기 SIEM 기술 명세

개발자(팀원)를 위한 명세다. 기능정의서 2차(No 1–85)에서 구현이 끝난 영역을 장별로 정리한다. 입문자용 따라 하기 문서는 `siren_만들기.md`(별도)다.

> 기준: 실제 코드(브랜치별 최신). 설계 결정(Q 번호)과 코드가 다르면 코드를 기준으로 썼다.
> 경로는 `capstone/` 기준이다. 예: `backend/services/auth.py`
> 영역이 늘면 이 파일에 장을 추가한다(영역 1~8이 모두 장으로 있다: 1~3장, 4~8장). 설치·배포(`install.sh`, systemd, HTTPS 등)는 9장이다(v0.123).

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
- [4장 로그 분석·위험 등급](#4장-로그-분석위험-등급) (No 86–116)
  - 4.1 개요·No 매핑 / 4.2 구성 파일 / 4.3 목록과 상세 / 4.4 3줄 요약 / 4.5 연관 이벤트 / 4.6 위험 등급 재정의 / 4.7 API / 4.8 권한과 VIEWER 마스킹 / 4.9 테이블과 기록 규칙 / 4.10 설계 근거 / 4.11 운영 / 4.12 검증 결과
- [5장 탐지·경보](#5장-탐지경보) (No 117–152)
  - 5.1 개요·No 매핑 / 5.2 구성 파일 / 5.3 탐지기 구조 / 5.4 탐지 규칙 / 5.5 탐지 흐름 / 5.6 위협 이벤트와 경보 / 5.7 API / 5.8 권한과 VIEWER 마스킹 / 5.9 입력 검증과 ReDoS 방어 / 5.10 설계 근거 / 5.11 운영 / 5.12 검증 결과
- [6장 통합 대시보드](#6장-통합-대시보드) (No 153–186)
  - 6.1 개요·No 매핑 / 6.2 구성 파일 / 6.3 위젯과 데이터 원천 / 6.4 시간별 사전 집계 / 6.5 기간과 추이 / 6.6 API / 6.7 권한과 마스킹 / 6.8 화면 / 6.9 테이블·기록 규칙 / 6.10 설계 근거 / 6.11 운영 / 6.12 검증 결과
- [7장 보고서 관리](#7장-보고서-관리) (No 187–212)
  - 7.1 개요·No 매핑 / 7.2 구성 파일 / 7.3 보고서의 조건 / 7.4 서버에 파일을 두지 않는다 / 7.5 숫자와 파일 / 7.6 API / 7.7 화면 / 7.8 권한 / 7.9 테이블·기록 규칙 / 7.10 설계 근거 / 7.11 운영 / 7.12 검증 결과
- [8장 시스템 설정](#8장-시스템-설정) (No 213–238)
  - 8.1 개요·No 매핑 / 8.2 구성 파일 / 8.3 설정값과 검증 메타데이터 / 8.4 로그 보관 기간과 자동 정리 / 8.5 경보 정책 / 8.6 화면 설정 / 8.7 시스템 상태·버전·저장 공간 / 8.8 이력 / 8.9 API / 8.10 권한 / 8.11 테이블·기록 규칙 / 8.12 설계 근거 / 8.13 운영 / 8.14 검증 결과
- [9장 설치·배포](#9장-설치배포) (기능정의서 No 없음, WBS 5.x)
  - 9.1 개요·구성 파일 / 9.2 번들 만들기 / 9.3 설치 흐름과 답변 / 9.4 DB 모드 / 9.5 파일·디렉터리·권한 / 9.6 systemd 유닛과 하드닝 / 9.7 파티션 타이머 / 9.8 nginx·TLS·보안 헤더 / 9.9 클라이언트 IP·514 포트 / 9.10 rsyslog 규칙 / 9.11 방화벽 / 9.12 업그레이드 / 9.13 제거 / 9.14 설치 확인 / 9.15 알려진 한계·확인하지 못한 것
- [부록 A 설정값 목록](#부록-a-설정값-목록) / [부록 B API 목록](#부록-b-api-목록) / [부록 C 알려진 한계](#부록-c-알려진-한계)

(2장에는 2.7이 없다. 설정값 목록을 부록 A로 모았기 때문이다. 4장은 영역 번호 순서에 맞춰 3장과 5장 사이에 있고, 4장의 위협·경보는 5장이 만든다.)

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
    DET["탐지기<br/>python -m detector"] -- "이벤트 → 위협 · 경보, 대시보드 시간별 집계" --> DB
```

네 프로세스는 **DB로만** 만난다. 서로 직접 호출하지 않으므로 하나를 재시작해도 나머지가 계속 돈다.

| 프로세스 | 실행 | 하는 일 | 상태 표시 |
|---|---|---|---|
| 웹 | `python run.py` (또는 WSGI) | `/api/*`, React 정적 파일, 전역 인증 가드, 업로드 접수, 규칙 관리·경보 처리·분석·위험 등급 재정의 API (4·5장), 대시보드 조회·화면 설정 API (6장), 보고서 미리 보기·생성·이력 API (7장), 설정·경보 정책·상태·이력 API (8장) | `/api/health` |
| 수집기 | `python -m collector` | Syslog 수신, REST 수집, 업로드 적재 (2장) | `service_status` `COLLECTOR` |
| 파서 | `python -m parser` | `raw_log`(PENDING) → `normalized_event`, SIEM 자체 이벤트(DB 감시) (3장) | `service_status` `PARSER` |
| 탐지기 | `python -m detector` | `normalized_event` → 위협 이벤트·경보 (5장). 탐지 뒤에 **대시보드 시간별 집계**(6장)와 **하루 한 번 로그 보관 기간 정리**(8장)도 한다. 웹이 아니라 별도 프로세스 | `service_status` `DETECTOR` |

데이터 흐름(한 줄): 장비 → (Syslog) 수집기 → `raw_log`(`parse_status=PENDING`) → 파서 → `normalized_event`(+ `parse_result`) → 탐지 → 위협 이벤트·경보. SIEM 자신의 로그인·관리자 작업은 `login_history`·`admin_audit_log`를 파서가 직접 읽어 `siren_*` 이벤트로 만든다(DB 감시, 3.9). 같은 내용이 로컬 syslog로도 사본이 나간다.

### 0.2 영역과 장

| 장 | 영역 | 기능정의서 No | 주요 테이블 |
|---|---|---|---|
| 1 | 로그인 및 인증 관리 | 1–24 | `admin_user`, `admin_session`, `login_history`, `admin_audit_log`, `system_setting` |
| 2 | 로그 수집 관리 | 25–54 | `collect_target`, `upload_file`, `collect_job`, `raw_log`, `service_status` |
| 3 | 로그 조회 및 파싱·정규화 | 55–85 | `parse_rule`, `parse_result`, `event_type`, `normalized_event` |
| 4 | 로그 분석 및 위험 등급 관리 | 86–116 | `severity_override`, `threat_event`(`flow_summary`), `alert`·`alert_history`(`SEVERITY`) |
| 5 | 탐지·경보 | 117–152 | `detection_rule`, `threat_event`, `threat_event_link`, `alert`, `alert_history`, `alert_policy`, `parse_cursor` |
| 6 | 통합 대시보드 | 153–186 | `user_preference`(TB_22), `stat_event_hourly`(TB_23), `stat_raw_hourly`, `stat_hour_state`, `parse_cursor`(`dashboard_dirty`) |
| 7 | 보고서 관리 | 187–212 | `report`(TB_24) |
| 8 | 시스템 설정 | 213–238 | `system_setting`(TB_25, 검증 메타데이터), `alert_policy`, `user_preference`, `service_status`, `admin_audit_log`, `login_history` |

분석·위험 등급(영역 4)은 4장, 탐지·경보(영역 5)는 5장, 통합 대시보드(영역 6)는 6장, 보고서 관리(영역 7)는 7장, 시스템 설정(영역 8)은 8장이다. 4장은 5장이 만든 위협·경보를 읽고, 6장은 1~5장의 데이터를 요약해 보여 주며, 7장은 6장과 같은 숫자로 PDF·CSV 보고서를 만들고, 8장은 앞 장들의 설정값을 화면에서 바꾸고 로그 보관 기간 정리를 맡는다.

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

- 개발은 Ubuntu VM에서 한다. 백엔드는 `capstone/backend/.venv`(Python 3.10), 의존성은 `pip install -r requirements.txt`(개발용은 `requirements-dev.txt`, `pytest` 포함). 주요 의존성: Flask, psycopg 3, `argon2-cffi`, `croniter`, `python-dotenv`, `tzdata`, `regex`(관리자 정규식 시간 제한), `fpdf2`(PDF 보고서, 7장).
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
| 09 | `09_detect.sql` | 탐지 보강: 시드 규칙 보정 2건, `detect.*` 설정값 10개 (05, 06, 08 다음) | 가능 |
| 10 | `10_analysis.sql` | 영역 4: `severity_override`, 인덱스, `analysis.*` 설정값 6개 (01, 05, 06 다음, 99 앞) | 가능 |
| 11 | `11_dashboard.sql` | 영역 6: `user_preference`, `stat_event_hourly`, `stat_raw_hourly`, `ix_raw_log_received`, `dashboard.*` 설정값 7개 (01, 02, 04, 06, 08 다음, 99 앞) | 가능 |
| 12 | `12_report.sql` | 영역 7: `report`(TB_24), `ix_report_created`, `report.*` 설정값 6개 (01, 06 다음, 99 앞) | 가능 |
| 13 | `13_settings.sql` | 영역 8: `system_setting` 검증 메타데이터 열·값(88개 키)과 보정, 새 설정 12개, `setting_pending_change`, 이벤트 유형 `siren_retention_reduce`·탐지 규칙, `user_preference` 테마 제약, 정리 함수(`purge_check_cutoff`·`purge_targets`·`purge_drop_partition`·`purge_default_batch`, 시험용 `create_month_partition`; `SECURITY DEFINER`), 앱 롤 `EXECUTE` 권한(psql 변수 `app_role` 필요) (01~12 다음, 99 앞) | 가능 |
| 14 | `14_ops.sql` | 설치·운영: `ensure_partitions_ahead()`(파티션 타이머, 9.7) | 가능 |
| 15 | `15_suricata.sql` | IDS 연동: 이벤트 유형 `ids_alert`, 파싱 규칙 `Suricata 경보`, 탐지 규칙 `IDS 고위험 경보`·`IDS 경보 반복` (04, 05, 08 다음, 99 앞. 9.16) | 가능 |
| 16 | `16_opnsense.sql` | 방화벽 연동: 파싱 규칙 `OPNsense 방화벽 차단 (IPv4)`·`(IPv6)`(이벤트 유형 `fw_blocked` 재사용), 탐지 규칙 `방화벽 차단 반복`·`관리 포트 접근 차단` (08 다음, 99 앞. 9.17) | 가능 |
| 99 | `99_grants.sql` | 앱 롤(`siren_app`) 권한. `admin_audit_log`와 `login_history`는 INSERT·SELECT만 | 가능 |

```
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh siren_db 06 07 08 99     # 지정한 파일만
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh --test                     # 테스트 DB 재생성 후 01 02 04 05 06 07 08 09 10 11 12 13 14 15 16 99 전체 적용
```

- **`sudo -u postgres`로 접속해 `SET ROLE <소유자>`로 실행한다.** DB 롤 비밀번호는 묻지 않고 sudo 비밀번호만 묻는다. `postgres` 계정이 홈 디렉터리를 읽을 수 없어 SQL은 표준 입력으로 넘기고 `psql`은 `/tmp`에서 실행한다.
- 하나라도 실패하면 `--single-transaction`으로 전체 롤백.
- 롤·DB 이름은 **환경변수 > `backend/.env` > 기본값** 순서: `DB_USER`(앱 롤, 필수), `DB_OWNER`(소유자 롤, 기본 `siren_db`), `DB_TEST_NAME`(`--test`가 만드는 DB, 기본 `siren_test`). 식별자 형식(영문·숫자·밑줄)만 허용한다.
- `99_grants.sql`은 psql 변수 `app_role`을 받는다. `init_db.sh`가 `DB_USER`를 `-v app_role=...`로 넘긴다. 직접 실행할 때는 변수를 줘야 한다.
- 새 테이블이나 파티션을 만든 뒤에는 99를 다시 실행한다(10이 만든 `severity_override`, 11이 만든 `user_preference`·`stat_*`, 12가 만든 `report`, 13이 만든 함수의 실행 권한 포함).
- **`ensure_partitions(n)`**: 이번 달부터 n개월 뒤까지 `raw_log`·`normalized_event`·`parse_result`의 월 파티션을 만들고 DEFAULT에 쌓인 해당 월 행을 새 파티션으로 옮긴다. 소유자 롤로 실행하며 PUBLIC의 실행 권한은 회수했고 `search_path`를 고정했다. 정의가 07(2개 테이블)과 08(3개 테이블)에 있으므로 **07 뒤에는 08도 함께** 실행한다. 정기 실행 타이머는 설치 단계에서 붙인다.
- 파티션 경계는 UTC, 화면 날짜·수집 구간·통계 날짜는 KST다.

### 0.5 실행

```
(.venv) user@vm:~/바탕화면/capstone/backend$ python run.py                 # 웹
(.venv) user@vm:~/바탕화면/capstone/backend$ python -m collector           # 수집기 (별도 터미널)
(.venv) user@vm:~/바탕화면/capstone/backend$ python -m parser              # 파서 (별도 터미널)
(.venv) user@vm:~/바탕화면/capstone/backend$ python -m detector            # 탐지기 (별도 터미널, 5.11)
(.venv) user@vm:~/바탕화면/capstone/backend$ flask --app run create-admin admin --name 관리자 --role ADMIN   # 첫 계정(1.9)
```

- 순서는 상관없다. 수집기가 꺼져 있으면 로그가 안 들어오고, 파서가 꺼져 있으면 `raw_log`가 `PENDING`으로 쌓였다가 켜면 따라잡는다. 탐지기가 꺼져 있으면 이벤트는 쌓이고 경보만 안 생기며(대시보드 시간별 집계와 로그 보관 기간 정리도 멈춘다), 켜면 커서(`parse_cursor`) 이후부터 따라잡는다.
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
| 분석 목록·상세·연관 이벤트(IP 기준) 조회(영역 4) | O | O | O (마스킹, 4.8) |
| 연관 이벤트(계정 기준) 조회(영역 4) | O | O | X |
| 위험 등급 재정의 요청·본인 요청 취소(영역 4) | O | O | X |
| 위험 등급 재정의 승인·반려(요청자 본인 제외, 영역 4) | O | X | X |
| 대시보드 조회, 내 화면 설정(영역 6) | O | O | O (계정 없음, 6.7) |
| 보고서 미리 보기·생성·이력·다시 내려받기(영역 7) | O | O | X (403, 메뉴 숨김) |
| 설정값 조회·변경, 저장 공간, 작업·로그인 이력(영역 8) | O | X | X |
| 경보 정책·시스템 상태·내 화면 설정 조회(영역 8) | O | O | O |
| 경보 정책 변경(영역 8) | O | X | X |
| 탐지 규칙 등록·수정·활성화·삭제(영역 5) | O | X | X |
| 경보 상태 변경·오탐 지정(영역 5) | O | O | X |
| 위협 상세의 원문·계정·관측값(영역 5) | O | O | X (마스킹, 5.8) |
| `/api/dev/*` (개발 프로필) | O | X | X |

- 가드는 `/api/*` 전체에 로그인을 요구한다(1.4). 역할 제한은 각 라우트가 `require_writable`(VIEWER 차단) 또는 `require_admin`(ADMIN만)을 호출해 건다. 둘 다 사용자를 알 수 없으면 401로 거부한다(fail-closed).
- 화면은 역할에 따라 버튼과 폼을 숨기지만 편의일 뿐이고 **서버가 최종 검사**한다.

### 0.7 공통 규칙

- **오류 응답**은 `{"error": "문장"}` 형식이다. `register_error_handlers`를 쓰는 Blueprint(`auth`, `collect`, `collect_target`, `logs`, `alert`, `detection_rule`, `threat_event`, `code`, `report`, 개발용 `dev_detect`)는 예외·HTTP 오류(413 등)도 이 JSON으로 나간다. `ApiError`는 처리하면서 롤백한다.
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
| `routes/collect_target.py`, `alert.py`, `detection_rule.py` | 변경 API에서 `require_writable` 호출 (VIEWER 차단). 수집 대상 3곳, 경보 2곳. 탐지 규칙 4곳은 영역 5 보강에서 `require_admin`(ADMIN만)으로 바뀌었다(5.7.1) |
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
| `services/threats.py`, `services/detect.py` | 영역 5 코드(5장). 시각 위조 대응(`# 보안점검 H2`)이 들어 있다(3.6) |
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

**규칙 관리 화면**(1.2, Q3 변경): 기본 규칙은 시드(08·15·16)로 넣고, ADMIN은 로그 조회 › 변환 결과 › **파싱 규칙**에서 규칙을 등록·수정·사용/중지하고 저장 전에 표본 한 줄로 **시험**한다(`services/parse_rules.py`). 새 로그 종류용 **이벤트 유형**도 거기서 추가한다.

- 웹에서 만들거나 고친 규칙은 `is_custom = TRUE`가 된다. 시드 SQL의 `ON CONFLICT (name) DO UPDATE … WHERE NOT parse_rule.is_custom` 때문에 **업그레이드로 시드를 다시 적용해도 덮어쓰지 않는다**(시드에서 고친 내용도 그 규칙에는 들어가지 않는다). 손대지 않은 시드 규칙은 지금처럼 갱신된다(`is_active`는 유지).
- 바꿀 수 없는 규칙: SIEM 자체 기록(category `SIEM_AUDIT`, 위조 방지 3.9)과 priority 32000 이상(`Syslog 기본`, 모든 Syslog 수용). 웹 규칙의 우선순위는 1~31999, 분류는 `SIEM_AUDIT` 금지.
- 검증: 이름 100자·중복 409, 로그·이벤트 유형 존재, 패턴 각 2,000자(program 200자), 위험 정규식(중첩 반복) 거절(탐지 규칙과 같은 `dangerous_regex`), 파서와 같은 방법(`engine.compile_rules`)으로 컴파일, 매핑은 추출 패턴의 그룹 → 표준 컬럼(`source_ip`·`dest_ip`·`dest_port`·`user_account`·`host_name`), `_`로 시작하는 내부 매핑(`_kv`·`_event_type`) 금지.
- 시험(`POST /api/logs/rules/test`): 저장하지 않는다. 사용 중인 규칙들 사이에 입력한 규칙을 우선순위대로 끼워 넣고 파서 엔진으로 표본을 파싱한다. 결과는 정규화 결과, 실패 사유, **다른 규칙이 먼저 가져갔는지**다. 시각은 원문 그대로 둔다(`trust_time`).
- 파서는 `parse.rule_refresh_sec`(30초)마다 규칙을 다시 읽으므로 재시작이 필요 없다. 모든 변경은 `admin_audit_log`(메뉴 `파싱 규칙`)에 남는다.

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
| `siren_retention_reduce` | SIEM 로그 보관 기간 단축 예약 | AUTH | 감사 기능 무력화 | T1070 | HIGH |
| `ids_alert` | IDS 경보 (Suricata) | NETWORK | IDS 탐지 | - | LOW (15, 9.16) |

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
| 90 | Suricata 경보 (15) | `ids_alert` | `suricata` | `src_ip`→source_ip, `dst_ip`→dest_ip, `dst_port`→dest_port. sid·signature·classification·`ids_priority`·proto는 `extra` (9.16) |
| 91·92 | OPNsense 방화벽 차단 IPv4·IPv6 (16) | `fw_blocked` | `filterlog` | 차단·거부 줄만. `src_ip`→source_ip, `dst_ip`→dest_ip, `dst_port`→dest_port. 규칙 번호·라벨·인터페이스·동작·방향·proto·src_port는 `extra` (9.17) |
| 32000 | Syslog 기본 (헤더만) | `syslog_generic` | `.{0,128}` | 마지막 안전망 |

웹 접근 로그를 syslog로 보낼 때는 program 이름이 `nginx`/`apache2`/`httpd`여야 규칙에 맞는다. 파일로 올린 접근 로그는 72·73(program NULL)이 받는다.

일반 로그가 대부분이라는 점에 유의한다. 실제 VM 로그 1,884건 중 1,468건이 `syslog_generic`이다(3.12).

#### 탐지 규칙 시드

08은 영역 5의 `detection_rule`에 `SIEM 로그인 반복 실패`를 넣는다(같은 이름이 있으면 넣지 않음): 방식 `THRESHOLD`, 로그 유형 AUTH, 이벤트 유형 `siren_login_failed`, 출발지 IP별, 5분(300초) 안에 10회, 등급 HIGH, 억제 600초, T1110.

15는 IDS 경보용 탐지 규칙 2개를 같은 방식으로 넣는다(9.16): `IDS 고위험 경보`(CONDITION, `extra.ids_priority` ∈ {1, 2}, HIGH, 억제 300초), `IDS 경보 반복`(THRESHOLD, 출발지 IP별 5분 안에 10회, CRITICAL, 억제 600초).

16은 방화벽 차단용 탐지 규칙 2개를 넣는다(9.17): `방화벽 차단 반복`(THRESHOLD, `fw_blocked`, 출발지 IP별 60초 안에 30회, MEDIUM, 억제 600초, T1046), `관리 포트 접근 차단`(CONDITION, `dest_port` ∈ {22, 23, 445, 1433, 3306, 3389, 5432}, MEDIUM, 억제 600초, T1021). `fw_blocked`는 08의 UFW·iptables 규칙과 함께 쓰므로 어느 방화벽에서 와도 적용된다.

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
| GET | `/api/logs/rules` | 파싱 규칙 목록 (`is_custom` 포함. 패턴·매핑은 ADMIN·ANALYST만) |
| POST | `/api/logs/rules` | 파싱 규칙 등록 (**ADMIN**, 201) |
| PUT | `/api/logs/rules/<id>` | 파싱 규칙 수정 (**ADMIN**, `is_custom` = TRUE) |
| PATCH | `/api/logs/rules/<id>/active` | 사용/중지 `{"is_active": bool}` (**ADMIN**) |
| POST | `/api/logs/rules/test` | 저장 없이 시험: 규칙 본문 + `sample` (+ 수정 중이면 `parse_rule_id`) (**ADMIN**) |
| POST | `/api/logs/event-types` | 이벤트 유형 추가 `event_type_code`(소문자·숫자·_ 2~50자)·`name`·`log_type_code`·`attack_type`·`mitre_technique`·`default_severity` (**ADMIN**, 201, 중복 409) |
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
| `admin_audit_log` | `RETENTION_REDUCE`(8.4.2) | `siren_retention_reduce`(HIGH) | `action`, `menu`, `target`, `summary` |
| `admin_audit_log` | `LOCK`·`RETENTION_REDUCE` 외 모든 action | `siren_admin_action` | `action`, `menu`, `target`, `summary`, `role` |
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

## 4장 로그 분석·위험 등급

기능정의서 2차 No 86–116(영역 4). 탐지(5장)가 만든 위협 이벤트(`threat_event`)를 사람이 분석하는 화면과 API다. 위협의 목록·상세, 3줄 요약, 같은 출발지 IP·계정의 연관 이벤트를 보여 주고, 자동으로 부여된 **위험 등급을 바꾸자는 요청(재정의)**을 받아 다른 ADMIN이 승인·반려한다. 웹(Flask)만 쓰고 새 프로세스는 없다. 번호는 5장보다 앞이지만 5장이 만든 위협·경보를 읽으므로 5장을 먼저 읽는 편이 쉽다.

> 이 장은 `feature/analysis` 브랜치의 커밋하지 않은 변경 상태를 읽고 썼다. 코드와 이 문서가 다르면 코드를 기준으로 한다.
> 개발 VM에서 확인한 것(2026-11-30): pytest 626 passed, 2 skipped(전체, 전달받은 결과)와 e2e 1회(4.12). 화면을 눌러 보는 시험은 따로 하지 않았다.

### 4.1 개요와 기능정의서 매핑

| 기능정의서 No | 기능 | 구현 위치 |
|---|---|---|
| 92–94 | 연관 이벤트(같은 출발지 IP, 같은 계정) 조회 | `GET /api/analysis/threats/<id>/related` |
| 95–96 | 위협의 3줄 요약(누가·무엇을·언제 / 맥락 / 판정) | `services/summary.py`, 상세 응답의 `summary` |
| 97–111 | 위험 등급 재정의: 요청, 승인, 반려, 취소, 이력 | `/api/analysis/overrides*`, `services/analysis.py` |
| 112–116 | 분석 결과 목록(기간, 로그 유형, 위험 등급 검색) | `GET /api/analysis/threats` |

86–91은 코드에 번호 표기가 없다. 목록·상세 화면의 기본 조회에 해당하는 것으로 본다(추정).

결정 사항(사용자 승인, 4.10):

- **단위는 `threat_event`다.** `normalized_event.severity`는 건드리지 않는다.
- **요청은 ANALYST·ADMIN, 승인은 요청자가 아닌 ADMIN**, 요청자는 취소할 수 있다.
- **승인하면 경보 등급도 바뀐다.** 경보가 없으면 경보 정책(`alert_policy`)에 따라 만든다. 닫힌 경보는 다시 열지 않고 `alert_history`에 `SEVERITY`를 남긴다.
- **3줄 요약은 템플릿이다.** 외부로 보내지 않는다. 1–2줄은 탐지 때 또는 상세를 처음 볼 때 한 번 만들고 다시 만들지 않는다. **3줄(판정)은 읽을 때마다 지금 값으로 만든다.** VIEWER에게는 계정을 가린 판이 나간다.

### 4.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `routes/analysis.py` | `/api/analysis/*` 라우트 (본문이 없으면 `{}`로 본다) |
| `services/analysis.py` | 목록·상세, 연관 이벤트, 재정의 요청·승인·반려·취소, 승인 반영(`_apply`) |
| `services/summary.py` | 1–2줄 만들기(`build`), 저장(`fill`), 시간 상한 안에서 안전하게 저장(`fill_safe`), 읽을 때 3줄(판정) 만들기(`verdict`)·합치기(`lines`), 연관 범위(`window`), 계정 가림 판정(`account_masked`, 목록·상세·요약 공용) |
| `services/threats.py` | `create()`가 끝에 `summary.fill()`을 부른다. 상세·가림 함수(`_masked_group_key`)는 5장과 공용 |
| `services/alerts.py` | `ACTION_SEVERITY = "SEVERITY"` 추가. 승인 때 경보 생성·이력 기록에 재사용(`create_from_threat`, `_history`). 경보 이력 조회에서 `SEVERITY`의 `comment`를 VIEWER에게 가림 |
| `database/10_analysis.sql` | `severity_override`(TB_17), 인덱스, 설정값 6개 (여러 번 실행해도 안전) |
| `database/05_detect_alert.sql` | `alert_history.action` 주석에 `SEVERITY` 추가(컬럼 길이 20이라 스키마 변경 없음) |
| `database/init_db.sh` | `ALL`에 `10` 추가 |
| `run.py` | `analysis` Blueprint 등록 |
| `tests/test_analysis.py`, `test_analysis_security.py`, `test_analysis2.py` | 영역 4 테스트(기능 16, 보안 9, 추가 26). 동시성 시험 포함 |

#### 프론트 (`frontend/src/`)

| 파일 | 역할 |
|---|---|
| `pages/AnalysisPage.jsx` | 분석 화면. 아래 4.7.4 |
| `pages/AlertsPage.jsx` | 경보 행에 위협 번호 링크(`#analysis?threat=<id>`) 추가 |
| `App.jsx` | `currentPage()`가 `#analysis?threat=5`처럼 쿼리가 붙어도 `?` 앞까지를 화면 키로 쓴다 |

### 4.3 분석 결과 목록과 상세

#### 목록 `GET /api/analysis/threats`

- **기간 필수**: `from`, `to`(KST 날짜). 3장 `/api/logs/events`와 같은 `period()`를 써서 최대 `ui.raw_search_max_days`(7일), 순서 오류는 400. 기준은 **탐지 시각**(`detected_at`)이다.
- 필터: `log_type`(로그 유형), `severity`(알 수 없는 등급은 400). 최신 탐지순. `page × size ≤ 1,000,000`, `size` 최대 200(5.7.2와 같음).
- 항목: `threat_id`, `threat_no`, 시각(`detected_at`, `first_event_time`, `last_event_time`), `rule_id`·`rule_name`, `event_type_code`·`event_type_name`, `log_type_code`, `severity`, `event_count`, `source_ip`, `user_account`·`user_masked`, `group_key`·`group_key_masked`, `alert_id`·`alert_no`, `has_pending_override`(대기 중 재정의 요청이 있는지).
- **이벤트 유형**은 규칙에 유형이 있으면 그것, 규칙에 유형이 없으면(여러 유형 조건) 연결된 이벤트 중 가장 최근 것의 유형이다.

#### 상세 `GET /api/analysis/threats/<id>?logs=N`

5장의 위협 상세(`threats.detail`)에 다음을 더한다. 없으면 404.

- `threat`: 5장의 항목에 목록 항목 필드를 합친다(딥 링크로 바로 열어도 화면이 목록 없이 그릴 수 있게).
- `summary`: 3줄 요약(문자열 3개의 배열). 요약을 아직 만들지 못했거나(시간 초과 등), VIEWER용이 없으면 `null`(4.4).
- 상세와 연관 이벤트 쿼리에도 3장과 같은 **시간 상한**(`LOGS_QUERY_TIMEOUT_MS`, `limit_time`)을 건다. 넘으면 400 `검색 시간이 초과되었습니다...`.
- `overrides`: 이 위협의 재정의 이력(최근순). 항목마다 `can_process`, `can_cancel`(지금 사용자가 처리·취소할 수 있는지, 화면이 버튼을 그리는 용도이고 서버가 다시 검사한다).
- 원문·계정·관측값의 마스킹은 5.8과 같다.

### 4.4 3줄 요약

위협 하나를 세 줄로 설명한다. 외부 서비스로 보내지 않는 **고정 템플릿**이다. 나중에 LLM을 붙일 수 있게 `summary.py` 한 곳에 모았다(지금은 쓰지 않음).

| 줄 | 내용 | 예 |
|---|---|---|
| 1 | 누가·무엇을·언제 | `출발지 IP 192.0.2.66 · 계정 scan12: 2026-11-30 … ~ … 동안 'SSH 인증 실패' 12건 (계정 12개)` |
| 2 | 맥락 | `맥락: 전후 24시간 같은 출발지 IP의 다른 이벤트 — 없음` |
| 3 | 판정(**읽을 때 만듦**) | `판정: 규칙 'SSH 반복 인증 실패' → 위험 등급 CRITICAL, 경보 ALT-0007` |

- **1줄**: 출발지 IP, 계정(없으면 그룹 키), 첫~마지막 이벤트 시각(KST), 이벤트 유형 이름과 `event_count`. 근거 이벤트에 계정·호스트가 여럿이면 `(계정 N개, 호스트 M개)`를 붙인다.
- **2줄**: 위협의 처음~마지막 시각 **앞뒤로 `analysis.related_window_hours`(24시간)** 범위에서, 같은 출발지 IP(IP가 없으면 같은 계정)의 **다른** 이벤트(이 위협의 근거로 이미 연결된 것은 제외)를 유형별 건수 많은 순으로 `analysis.summary_context_types`(5)개까지 적는다. 출발지 IP도 계정도 없으면 찾지 않는다고 적는다. **집계는 최근 `analysis.summary_scan_max`(10,000)건까지만 읽는다.** 그 수에 닿으면 끝에 `(최근 10000건 이상 중 집계)`를 붙인다.
- **3줄**: 규칙 이름, **현재** 위험 등급, 경보 번호(없으면 `경보 없음`). 저장하지 않고 **읽을 때마다** 지금 값으로 만든다(`summary.verdict`). 그래서 재정의 승인이나 늦게 생긴 경보가 바로 보인다. 전체판·VIEWER판 모두 같은 3줄이다(계정이 없다).
- **언제 만드나**: 1–2줄만 저장한다. ① 탐지가 위협을 만들 때(`threats.create` 끝, 같은 트랜잭션) ② 요약이 없는 예전 위협은 상세를 처음 열 때(`analysis.detail`). `flow_summary IS NULL`일 때만 UPDATE하므로 **한 번 만든 1–2줄은 다시 만들지 않는다**(맥락은 그 시점의 사실). 예전에 3줄로 저장된 행도 앞 2줄만 쓴다.
- **안전하게 만들기(`fill_safe`)**: 요약 때문에 탐지 배치나 상세 조회가 실패하거나 오래 걸리면 안 된다. 그래서 **세이브포인트** 안에서 `statement_timeout`을 `analysis.summary_timeout_ms`(500ms)로 걸고 만들고, 끝나면 이전 값으로 **되돌린다**(세이브포인트를 RELEASE해도 `SET LOCAL` 값이 트랜잭션 끝까지 남기 때문). 실패하면 경고만 남기고 `flow_summary`를 NULL로 둔다. 상세를 열 때 다시 시도하고, 그동안 상세의 `summary`는 `null`이다.
- **저장 위치**: `threat_event.flow_summary`(줄바꿈으로 이은 **1–2줄**), `summary_generated_at`.
- **VIEWER용**: 계정 값은 1줄의 "누가"에만 나오므로, 만들 때 그 부분을 `계정(가림)`(또는 `그룹(가림)`)으로 바꾼 1–2줄을 `evidence.summary_viewer`에 **함께 저장**한다. 읽을 때 문자열을 지우는 방식은 계정이 다른 줄에 섞였는지 알 수 없어 쓰지 않았다. **2줄이 계정 기준 맥락**(출발지 IP가 없어 같은 계정으로 찾은 경우)이면 VIEWER판은 통째로 `맥락: 계정 기준 맥락은 분석가 이상만 볼 수 있습니다`로 바꾼다(집계 결과 건수도 계정 정보를 드러내므로). 숨길지는 한 곳의 판정(4.8 `account_masked`)을 쓴다. VIEWER용이 없는 행은 VIEWER에게 `summary: null`이다.

### 4.5 연관 이벤트 `GET /api/analysis/threats/<id>/related`

- 쿼리: `by`(`ip` 기본, 또는 `user`), `size`(기본 50, 최대 200).
- 범위는 4.4의 2줄과 같다(위협 전후 `analysis.related_window_hours`시간). 위협의 출발지 IP(`by=ip`) 또는 계정(`by=user`)과 같은 이벤트를 최근순으로 돌려준다. 이 위협의 근거 이벤트도 포함한다(2줄의 "다른 이벤트"와 달리 제외하지 않는다).
- 응답: `{by, from, to, total, size, content}`. 항목: `event_id`, `event_time`, `event_type_code`·`event_type_name`, `severity`(이벤트에 반영된 등급, 없으면 null), `target_id`·`target_name`, `host_name`, `source_ip`, `user_account`.
- 오류: `by`가 둘이 아니면 400. 위협에 출발지 IP(또는 계정)가 없으면 400. **VIEWER가 `by=user`를 쓰면 403** `사용자 계정 기준 연관 이벤트는 분석가 이상만 볼 수 있습니다`(가린 계정 값을 결과 유무로 추측할 수 없게. 3장 `user` 검색과 같음). VIEWER의 `by=ip` 결과는 5.8의 `mask_event_fields`로 로그인 실패 계열 계정을 가린다.

### 4.6 위험 등급 재정의

위협의 위험 등급(`threat_event.severity`)을 사람이 바꾸는 절차다. 자동 부여 등급은 `original_severity`에 그대로 남는다.

```mermaid
stateDiagram-v2
    [*] --> PENDING: 요청 (ANALYST · ADMIN)
    PENDING --> APPROVED: 승인 (요청자가 아닌 ADMIN)
    PENDING --> REJECTED: 반려 (요청자가 아닌 ADMIN)
    PENDING --> CANCELED: 취소 (요청자 본인)
    APPROVED --> [*]
    REJECTED --> [*]
    CANCELED --> [*]
```

- **요청** `POST /threats/<id>/overrides`: 본문 `{"to_severity", "reason"}`. `reason`은 필수, 앞뒤 공백 제거, `analysis.override_reason_max`(500)자 이하. 현재 등급과 같으면 400. 위협 행을 `FOR UPDATE`로 잠그고 만든다. **위협 1건에 대기 중 요청은 하나**다(부분 유일 인덱스 `ux_override_pending`). 동시에 둘이 들어오면 하나는 409 `이 위협에는 이미 처리 대기 중인 재정의 요청이 있습니다.`. 요청 당시 등급을 `from_severity`에 저장한다.
- **승인** `POST /overrides/<id>/approve`, **반려** `/reject`: ADMIN만, 본문 `{"comment"}`(선택, `analysis.override_comment_max` 500자 이하). **요청자 본인은 승인·반려할 수 없다**(403 `본인이 요청한 재정의는 승인 · 반려할 수 없습니다.`). 앱 검사에 더해 DB `CHECK (requested_by <> processed_by)`가 막는다. 이미 처리된 요청은 409 `이미 처리된 요청입니다. (현재: ...)`. **승인할 때 위협의 현재 등급이 요청 당시(`from_severity`)와 다르면 409** `요청 뒤 위험 등급이 바뀌었습니다...`(다른 경로로 바뀐 등급을 모르고 덮어쓰지 않게).
- **취소** `POST /overrides/<id>/cancel`: 요청자 본인만(`processed_by`는 NULL, `processed_at`은 기록). 남의 요청이면 403 `본인이 요청한 재정의만 취소할 수 있습니다.`.
- 요청·승인·반려·취소는 모두 `admin_audit_log`에 기록한다(메뉴 `로그 분석 · 위험 등급`, 생성·승인·반려·취소).
- **동시성**: 요청 행(`FOR UPDATE`)을 먼저 잠그고 위협 행, 경보 행을 잠근다. 같은 요청을 두 ADMIN이 동시에 승인하거나, 승인과 취소가 동시에 들어오면 **정확히 하나만 200이고 나머지는 409**다(동시성 시험으로 확인).
- **요청·취소의 반복에는 횟수 제한이 없다.** 요청과 취소를 계속 반복할 수는 있지만 승인에는 다른 ADMIN이 필요하므로 그 반복이 경보를 쏟아내지는 않는다(C.5).

#### 승인 반영 (`_apply`, 승인과 같은 트랜잭션)

1. `threat_event.severity`를 새 등급으로 바꾼다. `original_severity`는 그대로다.
2. **연결된 경보가 있으면** 경보의 `severity`를 바꾼다. **상태(`status`)와 오탐 표시는 그대로**다. 처리 완료(`RESOLVED`)인 경보를 다시 열지 않는다.
3. **경보가 없으면** 새 등급과 경보 정책(`alert_policy`)에 따라 5장과 같은 방법(`create_from_threat`)으로 만든다. 제목은 탐지 엔진과 같은 규칙(`detect._title`, 계정 가림 포함)이다. 정책이 `NONE`이면(INFO 기본) 만들지 않는다. 정책이 `THRESHOLD`면 그 조건을 따른다.
4. 경보를 바꾸거나 만들었으면 `alert_history`에 `SEVERITY`(이전 등급 → 새 등급, 처리 의견)를 남긴다.
5. `normalized_event.severity`(이벤트의 검색용 등급)는 **바꾸지 않는다.** 연관 이벤트 목록의 `severity`와 위협의 등급이 다를 수 있다(Q1).

### 4.7 API 명세

모든 경로는 `/api/analysis` 아래이고 로그인이 필요하다. 오류는 `{"error": 문장}`. **POST는 `Content-Type: application/json`이어야 하므로 본문이 필요 없는 요청도 `{}`를 보낸다**(없으면 415, 1.4).

#### 4.7.1 조회

| 메서드·경로 | 권한 | 설명 |
|---|---|---|
| GET `/analysis/threats` | 로그인 | 목록. `from`, `to`(필수), `log_type`, `severity`, `page`, `size` (4.3) |
| GET `/analysis/threats/<id>` | 로그인 | 상세 + `summary` + `overrides`. `logs`(1~100, 기본 3) |
| GET `/analysis/threats/<id>/related` | 로그인(`by=user`는 ADMIN·ANALYST) | 연관 이벤트 (4.5) |
| GET `/analysis/overrides` | 로그인 | 재정의 요청 목록. `status`=`PENDING`/`APPROVED`/`REJECTED`/`CANCELED`/`ALL`(기본), `page`, `size`. 알 수 없는 값은 400 |

재정의 항목: `override_id`, `threat_id`, `threat_no`, `from_severity`, `to_severity`, `reason`, `status`, `requested_by`(로그인 ID), `requested_at`, `processed_by`, `processed_at`, `process_comment`, `can_process`, `can_cancel`.

#### 4.7.2 변경

| 메서드·경로 | 권한 | 본문 | 설명 |
|---|---|---|---|
| POST `/analysis/threats/<id>/overrides` | ADMIN·ANALYST | `{"to_severity","reason"}` | 요청, 201 |
| POST `/analysis/overrides/<id>/approve` | ADMIN(요청자 제외) | `{"comment"}` 선택 | 승인 |
| POST `/analysis/overrides/<id>/reject` | ADMIN(요청자 제외) | `{"comment"}` 선택 | 반려 |
| POST `/analysis/overrides/<id>/cancel` | 요청자 본인 | `{}` | 취소 |

#### 4.7.3 상태코드 요약

| 코드 | 경우 |
|---|---|
| 400 | 알 수 없는 등급·상태·`by`, 현재 등급과 같음, 사유 누락·길이 초과, 기간 오류, 출발지 IP·계정 없음 |
| 401 | 로그인 안 함(사용자 불명) |
| 403 | VIEWER의 요청·취소, ADMIN이 아닌 승인·반려, 요청자 본인의 승인·반려, 남의 요청 취소, VIEWER의 `by=user` |
| 404 | 위협·재정의 요청 없음 |
| 409 | 이미 대기 중 요청이 있음, 이미 처리된 요청, 승인 때 등급이 요청 당시와 다름 |
| 415 | POST인데 JSON이 아님 |

검증 문구는 `변경 사유를 입력해 주세요.`, `변경 사유는 500자 이하로 입력해 주세요.`, `처리 의견은 500자 이하로 입력해 주세요.` 형식이다(숫자는 설정값). 화면이 `N자`를 읽어 입력 한도를 맞춘다.

#### 4.7.4 화면 (`AnalysisPage.jsx`)

- **상단 필터**: 기간(기본 최근 7일), 로그 유형, 위험 등급, 조회 버튼.
- **왼쪽 목록**: 발생 시각, 이벤트, 유형, 위험 등급. 대기 중 재정의가 있으면 `재정의 대기` 배지. 행을 누르면 오른쪽 상세.
- **오른쪽 상세**: 3줄 요약, 규칙·적용 조건·관측값, 관련 로그 원문(5장과 같은 마스킹), 연관 이벤트(IP 기준 / 계정 기준 전환. VIEWER는 계정 기준이 막힘).
- **아래**: 위험 등급 재정의 요청 폼(ADMIN·ANALYST만, 사유 글자 수 표시)과 **재정의 요청 이력** 표. `대기 중만 보기`(기본) / `전체` 토글. 행마다 요청자·대상 위협 링크·변경 전후 등급·사유·처리 의견·상태. `can_process`면 승인·반려, `can_cancel`이면 취소 버튼.
- **딥 링크**: 경보 목록의 위협 번호가 `#analysis?threat=<id>`로 걸려 있어, 누르면 이 화면이 그 위협을 열어 둔 채 나타난다. 이력 표의 위협 번호도 같다.
- 역할에 따른 숨김은 편의이고, 서버가 최종 검사한다.

### 4.8 권한과 VIEWER 마스킹

| 기능 | ADMIN | ANALYST | VIEWER |
|---|---|---|---|
| 목록·상세·연관 이벤트(IP 기준) 조회 | O | O | O (마스킹) |
| 연관 이벤트(계정 기준) | O | O | X (403) |
| 재정의 요청 | O | O | X |
| 재정의 승인·반려 | O (요청자 제외) | X | X |
| 재정의 취소 | O (본인 요청) | O (본인 요청) | X |

- **둘 이상의 ADMIN으로 운영해야 한다.** ADMIN이 한 명뿐이면 그 ADMIN이 낸 요청은 아무도 승인할 수 없고 취소만 된다. ANALYST가 낸 요청은 그 ADMIN이 승인할 수 있다.
- **계정 가림 규칙은 한 곳이다**(`summary.account_masked`, 목록·상세·요약 공용, fail-closed). VIEWER에게 계정을 숨기는 경우는 다음 중 **하나라도** 맞을 때다.
  - 규칙의 이벤트 유형이 없다(NULL, 여러 유형)거나 로그인 실패 계열(`MASK_USER_EVENT_TYPES`)이다.
  - **연결된 이벤트 중 하나라도** 로그인 실패 계열이다.
  - 그룹 키를 숨기는 위협이다(5.8의 `mask_group_key` 저장값 또는 현재 규칙 기준).
- 이 장에서 더해진 것: 목록의 `user_account`(`user_masked`), 상세의 3줄 요약(`summary_viewer`), 연관 이벤트의 사용자 검색 403.
- **재정의 요청의 자유 입력과 처리자도 VIEWER에게 가린다.** 사유(`reason`)와 처리 의견(`process_comment`)에는 사람이 로그인 ID나 값, 토큰을 적을 수 있고, `requested_by`·`processed_by`는 관리자의 로그인 ID다. VIEWER 응답에서는 다음과 같이 `null`이다: `reason`(`reason_masked: true`), `process_comment`(`comment_masked: true`, 의견이 있을 때), `requested_by`·`processed_by`(`actor_masked: true`). 화면은 `(가림)`으로 보인다. 변경 전후 등급, 상태, 시각은 그대로 보인다.
- **경보 이력의 `SEVERITY` 행**(`GET /alerts/<id>/history`)의 `comment`(승인 때 처리 의견)도 VIEWER에게는 `null`, `comment_masked: true`다.

### 4.9 테이블과 기록 규칙

#### severity_override (TB_17)

| 컬럼 | 의미 |
|---|---|
| `override_id` | PK |
| `threat_id` | 대상 위협 (FK) |
| `from_severity`, `to_severity` | 요청 당시 등급, 바꿀 등급. 서로 달라야 함(CHECK) |
| `reason` | 요청 사유(500자 컬럼, 길이 상한은 설정 `analysis.override_reason_max`) |
| `status` | `PENDING`/`APPROVED`/`REJECTED`/`CANCELED` |
| `requested_by`, `requested_at` | 요청자, 시각 |
| `processed_by`, `processed_at`, `process_comment` | 승인·반려한 ADMIN(취소면 NULL), 시각, 의견(500자 컬럼) |

- `CHECK (requested_by <> processed_by)`: 자기 요청 처리를 DB가 막는다(`processed_by`가 NULL이면 통과).
- `ux_override_pending`: `status = 'PENDING'`인 행은 위협당 하나(부분 유일 인덱스). `ix_override_threat`, `ix_override_status`는 조회용.
- 이 테이블은 행을 지우지 않는다(이력). 길이 설정은 컬럼 길이 이하여야 하고 테스트(`test_ddl_length_matches_setting`)가 확인한다.

#### 다른 테이블에 남는 것

- `threat_event`: `severity`(승인 때 변경), `flow_summary`·`summary_generated_at`(요약 1–2줄), `evidence.summary_viewer`(VIEWER용 1–2줄). `original_severity`는 변하지 않는다.
- `alert`: 승인 때 `severity` 변경 또는 생성. `alert_history`: 액션 `SEVERITY`(`from_value`/`to_value` = 이전·새 등급, `comment` = 처리 의견, 처리자).
- `admin_audit_log`: 요청·승인·반려·취소(`CREATE`/`APPROVE`/`REJECT`/`CANCEL`, 대상 `severity_override`). 5.6.3과 같이 파서의 DB 감시가 `siren_admin_action` 이벤트로 만든다(3.9).

### 4.10 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 단위는 `threat_event`** | 위험 등급의 원천이 위협 이벤트이고 경보는 그 사본이다. 정규화 이벤트의 `severity`는 탐지 때 "검색용으로 반영한 값"이라 사람이 바꾸는 대상이 아니다. 하나의 위협이 이벤트 수백 건을 묶으므로 이벤트를 하나씩 바꾸게 하지 않는다 |
| **Q2 요청과 승인을 나눔** | 한 사람이 등급을 낮춰 경보를 가라앉히는 것을 막는다(통제의 분리). 승인은 요청자가 아닌 ADMIN, 앱과 DB `CHECK` 이중. 요청자는 취소할 수 있다. ADMIN 두 명 이상이 운영 전제 |
| **Q3 승인하면 경보도 바뀐다** | 경보 목록의 등급과 분석 화면의 등급이 다르면 혼란이다. 경보가 없으면 정책대로 만들어 등급 상향이 놓치지 않게 한다. 닫힌 경보는 다시 열지 않는다(처리 기록을 보존). 변경은 `alert_history`에 `SEVERITY`로 남긴다 |
| **Q4 요약은 템플릿, 외부 전송 없음** | 로그의 IP·계정을 외부 서비스로 보내지 않는다. 결정적이라 같은 입력은 같은 요약이고 테스트가 쉽다. LLM은 나중 선택지로 `summary.py` 한 곳만 바꾸면 된다 |
| **Q5 1–2줄은 한 번 만들고 다시 만들지 않음, 3줄은 읽을 때 만듦, VIEWER판 분리 저장** | 위협 시점의 사실(누가·무엇을·언제, 맥락)은 그때 값으로 보존한다. 처음에는 3줄 모두 저장했는데 재정의 승인이나 늦은 경보 생성 뒤에도 판정 줄이 **옛 등급을 말했다**. 그래서 판정(현재 등급·경보 번호)만 읽을 때 만든다(Q5를 이렇게 다듬었다). 읽을 때 문자열에서 계정을 지우는 방식은 다른 줄에 섞이면 새므로 가린 판은 만들 때 함께 저장한다 |
| **Q6 목업 배치를 유지** | 필터, 목록+상세, 재정의 요청 폼과 이력 표 구성을 그대로 두고 필터·딥 링크(`#analysis?threat=<id>`)·`대기 중만 보기`를 더했다 |
| 승인 때 등급이 달라졌으면 409 | 요청과 승인 사이에 다른 경로로 등급이 바뀌었을 때 오래된 판단으로 덮어쓰지 않는다 |
| 위협 1건에 대기 요청 하나(부분 유일 인덱스) | 동시에 서로 다른 등급으로 요청해 승인 순서가 결과를 바꾸는 일을 막는다. 앱 검사 대신 DB가 보장해 경쟁 상태가 없다 |
| 기간 필수, `page × size` 상한 | 3장 조회와 같은 비용 상한 |

#### 보안 점검 대응 요약

| 항목 | 문제 | 대응 |
|---|---|---|
| 자기 승인 | 요청자가 스스로 승인해 통제가 무의미해짐 | 앱 403 + DB `CHECK (requested_by <> processed_by)` |
| 동시 요청·승인 | 같은 위협에 요청이 겹치거나 같은 요청을 두 번 처리 | 위협·요청 행 `FOR UPDATE`, 부분 유일 인덱스 → 409 |
| 오래된 승인 | 등급이 바뀐 뒤 옛 요청을 승인 | 승인 때 현재 등급 확인 → 409 |
| 요약으로 계정 노출 | VIEWER 요약에 계정 문자열 | 만들 때 가린 판을 저장, 없으면 `null`(fail-closed) |
| 연관 이벤트로 계정 추측 | VIEWER가 계정 기준 조회 결과 유무로 가린 계정을 추측 | `by=user` 403 |
| 닫힌 경보 | 승인이 처리 기록을 지움 | 상태·오탐은 그대로, 등급만 변경 + `SEVERITY` 이력 |
| 입력 길이 | 무제한 사유 | 설정 상한 500자(DB 컬럼과 일치를 테스트로 확인) |
| 요약이 탐지·상세를 멈춤 | 연관 이벤트가 매우 많으면 맥락 집계가 오래 걸려 탐지 배치·상세 조회가 지연·실패 | `fill_safe`: 세이브포인트 + `statement_timeout` 500ms(되돌림), 실패하면 NULL로 두고 나중에 재시도. 집계는 최근 10,000건까지(`이상` 표시), 상세·연관에 `limit_time` |
| 판정 줄이 옛 값 | 재정의 승인 뒤에도 요약이 옛 등급·`경보 없음`을 말함 | 3줄(판정)은 읽을 때 현재 값으로 만듦 |
| 자유 입력·로그인 ID 노출 | VIEWER가 재정의 사유·의견에서 민감한 값을, 요청자·처리자 로그인 ID를 봄. 경보 이력 의견도 마찬가지 | `reason`·`process_comment`·`requested_by`·`processed_by`를 `null`(`*_masked`), 경보 이력 `SEVERITY`의 `comment`도 `null` |
| 가림 규칙이 곳곳에 | 목록·상세·요약이 서로 다른 기준이라 한쪽에서 새어 나감 | `summary.account_masked` 한 곳, fail-closed(규칙 유형 NULL, 연결 이벤트 중 하나라도 로그인 실패 계열, 그룹 키 가림) |
| 계정 기준 맥락 | 출발지 IP 없는 위협의 맥락 집계가 계정의 다른 활동을 드러냄 | VIEWER판 2줄을 안내 문구로 바꿈 |
| 동시 승인·취소 | 같은 요청을 두 번 처리 | 요청 행 `FOR UPDATE`. 이중 승인, 승인 대 취소 모두 200 하나·409 하나(시험으로 확인) |

### 4.11 운영

- **DB 적용**: `./init_db.sh siren_db 10 99`. 10은 01, 05, 06 다음, 99 앞에서 실행한다. 여러 번 실행해도 안전하다(`IF NOT EXISTS`, 설정은 이미 있으면 유지). 새 테이블을 만들었으므로 **99(권한)를 다시 실행**한다. `init_db.sh`의 전체 목록(`--test` 포함)은 `01 02 04 05 06 07 08 09 10 99`다.
- **ADMIN 두 명 이상**으로 운영한다(4.8).
- 새 프로세스가 없다. 웹을 재시작하면 반영된다. 3줄 요약은 탐지기(5장)가 위협을 만들 때 함께 만들므로 탐지기도 새 코드로 재시작해야 새 위협에 요약이 붙는다. 그 전의 위협은 상세를 처음 열 때 만든다.
- 감사 이력은 `admin_audit_log`에서, 경보 쪽 변경은 `alert_history`(`action = 'SEVERITY'`)에서 본다.

### 4.12 검증 결과 (개발 VM, 2026-11-30)

- **pytest**: 전체 626 passed, 2 skipped(전달받은 결과). 영역 4 테스트는 세 파일이다. `test_analysis.py`(16), `test_analysis_security.py`(9: 요약 실패가 탐지를 멈추지 않음, 시간 초과 처리와 설정 복원, 맥락 집계 상한, VIEWER의 재정의 글·처리자 가림, 계정 가림 규칙 공용·fail-closed, 상세·연관의 시간 상한, 판정 줄의 현재 상태 반영, 계정 기준 맥락 가림), `test_analysis2.py`(26: 추가 시험, **동시성** 포함. 이중 승인과 승인 대 취소는 정확히 200 하나, 409 하나). 기능 시험 `test_analysis.py`는(요약 탐지·VIEWER판·지연 생성, 권한 표와 자기 승인, DB `CHECK`, 단일 대기·검증, 오래된 요청 409, 경보 정책별 생성, 닫힌 경보 유지·감사, 목록 필터·페이지·마스킹, 연관 이벤트, DDL 길이와 설정 일치, 한글 조사 선택).
- **e2e**: `192.0.2.66`에서 SSH 실패 12건(서로 다른 계정 `scan12` 등)이 위협 `EVT-20261130-0007`(CRITICAL)과 경보 `ALT-0007`을 만들었다. 3줄 요약은 다음과 같았다.
  - `출발지 IP 192.0.2.66 · 계정 scan12: … 'SSH 인증 실패' 12건 (계정 12개)`
  - `맥락: 전후 24시간 같은 출발지 IP의 다른 이벤트 — 없음`
  - `판정: 규칙 'SSH 반복 인증 실패' → 위험 등급 CRITICAL, 경보 ALT-0007`
  - VIEWER판은 첫 줄이 `계정(가림)`이다. (이 e2e는 3줄을 저장하던 때의 결과이고, 지금은 3번째 줄을 읽을 때 만든다. 내용은 같다.)
- 테스트·보안 점검에서 더 나오는 것이 있으면 이 절을 보강한다.

---

## 5장 탐지·경보

기능정의서 2차 No 117–152(WBS 5). 파서가 만든 정규화 이벤트(`normalized_event`)를 별도 프로세스인 **탐지기**(`python -m detector`)가 읽어 활성 규칙과 비교한다. 조건에 맞으면 위협 이벤트(`threat_event`)와 경보(`alert`)를 만든다. 웹은 규칙 관리, 탐지 결과 조회, 경보 처리 API만 맡는다. 이 장은 전제원이 구현한 영역 5를 보안 점검으로 보강한 뒤의 코드를 기준으로 쓴다. 위협을 분석하고 위험 등급을 재정의하는 쪽은 4장이다.

> 이 장을 쓰면서 아래 e2e(5.12)를 개발 VM에서 직접 실행해 확인했다(2026-11-30, 보안 재점검 뒤 한 번 더). 단위 테스트(pytest)는 전달받은 결과(584 passed, 2 skipped)를 5.12에 적었다.
> 이 장의 코드는 `feature/detect` 브랜치의 커밋하지 않은 변경 상태를 읽었다. 코드와 이 문서가 다르면 코드를 기준으로 한다.

### 5.1 개요와 기능정의서 매핑

| 기능정의서 No | 기능 | 구현 위치 |
|---|---|---|
| 117–129 | 탐지 규칙 등록·조회·수정·삭제·활성화 (규칙 수정은 version +1, 관리자 이력) | `routes/detection_rule.py`, `services/rules.py` |
| 130–136 | 탐지 실행: 조건 기반, 반복 행위(임계 횟수·시간 창), 위협 이벤트 생성 | `detector/__main__.py`, `services/detect.py`, `services/threats.py` |
| 137–141 | 탐지 결과 목록, 탐지 근거와 관련 로그 원문 | `GET /api/threats`, `/api/threats/<id>` |
| 143–144 | 경보 자동 생성(등급별 경보 정책) | `services/alerts.py` `create_from_threat` |
| 142, 145–152 | 경보 목록·검색, 상태 변경, 오탐 지정, 처리 이력 | `routes/alert.py`, `services/alerts.py` |

명세 외 추가(보강): 탐지기 별도 프로세스, DB 커서와 advisory lock, 준비된 이벤트만 읽는 커서, 위험 정규식 거절과 정규식 실행 시간 제한, 규칙 입력 상한, 위협 생성 상한, 규칙 변경 ADMIN 전용, VIEWER 마스킹, 경보 처리 감사 기록, 개발용 시험 API(`/api/dev/*`).

### 5.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `detector/__main__.py` | 탐지기 프로세스. 주기마다 `run_all()`, heartbeat 스레드, 종료 처리. Flask 앱이 없다 |
| `services/detect.py` | 탐지 엔진: `EventView`(필드 꺼내기), `CompiledRule`(조건 컴파일), `DetectionEngine`(커서·잠금·조건 기반·반복 행위·억제), `heartbeat()`, `run_once()` |
| `services/rules.py` | 규칙 CRUD, 입력 검증, 조건 요약 문자열, `dangerous_regex()`(위험 정규식 판별) |
| `services/events.py` | `normalized_event` 읽기: 커서 이후 "준비된" 이벤트, 기동 위치, 시간 창 안의 개수(`count_in_window`)와 최근 이벤트(`find_in_window`), 관련 로그 원문 |
| `services/threats.py` | 위협 이벤트 생성·연결, 중복 판단, 목록·상세, VIEWER 마스킹 |
| `services/alerts.py` | 경보 생성(정책), 검색, 요약, 상태 변경, 오탐, 이력, 감사 기록 |
| `services/common.py` | `can_see_raw`, `mask_event_fields`, `VIEWER_EXTRA_KEYS`, `MASK_USER_EVENT_TYPES`(3장의 `routes/logs.py`에서 옮겨 위협 상세와 공용), `require_admin`, `require_writable`, 관리자 정규식 도우미 `admin_regex`(`regex` 모듈 컴파일)·`timed`(실행 시간 제한)·`REGEX_ERRORS` (탐지와 파서 공용) |
| `services/settings.py` | `get_int()` 추가: 설정이 없거나 정수가 아니면 경고를 남기고 기본값을 쓴다(탐지가 설정 오류로 멈추지 않게) |
| `routes/detection_rule.py` | `/api/rules` |
| `routes/threat_event.py` | `/api/threats` |
| `routes/alert.py` | `/api/alerts` |
| `routes/dev_detect.py` | `/api/dev/simulate/<시나리오>`, `/api/dev/detect` (개발 프로필, ADMIN) |
| `database/04_detect_prereq.sql` | `event_type`, `normalized_event`, `service_status`, 월 파티션 |
| `database/05_detect_alert.sql` | `detection_rule`, `threat_event`, `threat_event_link`, `alert`, `alert_history`, `alert_policy`, `incident`, 시드 규칙 6개, 경보 정책 5행 |
| `database/09_detect.sql` | 보강: 시드 규칙 보정 2건, 탐지 설정값 14개 (여러 번 실행해도 안전) |
| `database/08_parse.sql` | `parse.regex_timeout_ms` 설정 추가 |
| `database/init_db.sh` | `ALL`에 `09` 추가 |
| `config.py`, `.env.example` | `DETECTION_INTERVAL_SEC`, `DETECTION_BATCH_SIZE`. `DETECTION_ENABLED`, `DETECTION_STARTUP_LOOKBACK_MIN`은 삭제 |
| `requirements.txt` | `regex>=2023.0` 추가(관리자 정규식 실행 시간 제한). 새 의존성이므로 `pip install -r requirements.txt`를 다시 한다 |
| `parser/engine.py`, `parser/__main__.py` | 파싱 규칙 정규식에도 같은 시간 제한(`parse.regex_timeout_ms`) 적용 |
| `run.py` | 웹이 탐지 스레드를 띄우던 `detect.init_app(app)` 삭제 |
| `tests/test_detect_h2.py`, `test_detect_engine.py`, `test_detect_api.py`, `detectsupport.py` | 영역 5 테스트와 도우미 |

#### 프론트 (`frontend/src/pages/`)

| 파일 | 역할 |
|---|---|
| `RulesPage.jsx` | 탭 2개(탐지 규칙 / 탐지 결과). 규칙 등록·수정·삭제·활성 토글과 폼은 **ADMIN에게만** 보인다(편의용, 서버가 최종 검사). 폼은 기본 항목 외에 **추가 조건**(필드·연산자·값 행, 필드는 표준 컬럼 또는 `extra.<키>`, `목록 중 하나`는 쉼표 구분), **예외**(필드·값 목록, IP 필드는 CIDR), **중복 억제(초)**, **ATT&CK 기법**을 편집한다(5.7.1 본문과 같은 값). 숨김 값은 `(숨김)`, 원문 자리에는 "원문은 분석가 이상만 볼 수 있습니다". 수정·삭제 버튼 칸은 표가 넓어도 오른쪽에 고정되어 항상 보인다. 삭제는 논리 삭제(`deleted_at`)이고 비활성화(`is_active = FALSE`)도 함께 한다 |
| `ParseRules.jsx` | 파싱 규칙 목록·등록·수정·사용/중지·시험·이벤트 유형 추가(LogsPage 변환 결과 탭). 변경은 ADMIN에게만 보인다(서버가 최종 검사). SIEM 자체 기록·`Syslog 기본`은 잠금 |
| `AlertsPage.jsx` | 경보 목록, 상태 칩 건수, 상태 한 단계 진행, 오탐 지정. 제목 옆 괄호에 출발지 IP의 수집 대상 이름, 둘째 줄에 `탐지: 장비 · 규칙 · 위협 번호`, 반복이 붙었으면 `반복 N회 · 마지막 시각`. "상세 보기"는 행 아래에 위협 상세(`/analysis/threats/<id>?logs=10`)를 펼친다: 3줄 요약, 탐지 규칙·조건·관측값, 발생 서버·출발지 IP·사용자 계정·탐지 시각·발생 구간·이벤트 수, 관련 로그 원문 최대 10줄. 작업 버튼 칸은 표가 넓어도 오른쪽에 고정 |

### 5.3 탐지기 구조

```mermaid
flowchart LR
    N[("normalized_event")] -- "event_id > 커서<br/>번호순으로 이어진 준비된 것만<br/>1,000건" --> D["탐지기 배치<br/>(한 트랜잭션)"]
    R[("detection_rule<br/>(활성)")] --> D
    D -- "조건 기반 / 반복 행위" --> T[("threat_event<br/>threat_event_link")]
    T --> A[("alert<br/>alert_history")]
    D -- "같은 트랜잭션에서 커서 이동" --> C[("parse_cursor<br/>name = 'detector'")]
    D -. "10초마다" .-> S[("service_status<br/>DETECTOR")]
    W["웹 API"] -- "규칙 관리 · 결과 조회 · 경보 처리" --> R
    W --> T
    W --> A
```

- **웹과 별도 프로세스다.** 예전에는 웹 안의 스레드가 탐지했다. 규칙의 정규식이 느려지면 웹 서버까지 멈췄다(재현됨). 이제 `python -m detector`가 따로 돌고, 웹은 탐지하지 않는다. 웹을 껐다 켜도 탐지는 계속된다.
- **주기**: `DETECTION_INTERVAL_SEC`(10초)마다 `run_all()`을 부른다. 쌓인 이벤트가 `DETECTION_BATCH_SIZE`(1,000)건보다 많으면 배치가 빌 때까지 이어서 돈다. 종료 신호가 오면 진행 중인 배치까지만 하고 멈춘다.
- **처리 위치(커서)는 DB에 있다.** `parse_cursor`의 `detector` 행(`last_id`)에 마지막으로 처리한 `event_id`를 둔다. 커서 이동은 **위협·경보를 만드는 같은 트랜잭션**에서 한다. 중간에 실패하면 모두 롤백되고 다음 회차가 같은 위치부터 다시 한다. 메모리에 두지 않으므로 탐지기를 꺼 둔 시간과 무관하게 이어서 처리한다.
- **첫 시작**: `detector` 행이 없으면 `detect.startup_lookback_min`(60분) 전 이후의 가장 작은 `event_id - 1`에서 시작한다. 그 기간에 이벤트가 없으면 현재 최대 `event_id`에서 시작한다(소급 안 함). 행이 생긴 뒤에는 이 값을 쓰지 않는다.
- **커밋이 늦은 낮은 번호 건너뛰기 방지**: `event_id`는 INSERT 때 받지만 커밋은 늦을 수 있다. 더 큰 번호를 먼저 처리하면 낮은 번호를 영영 놓친다. 그래서 커서 이후 이벤트를 번호순으로 읽다가 **처음으로 "준비되지 않은" 행에서 멈추고, 그 앞의 이어진 구간만** 처리한다. 준비 조건은 둘 다 만족해야 한다.
  - 만든 지 `detect.cursor_lag_sec`(10초)가 지났다(`created_at < now() - lag`).
  - 그 행을 쓴 트랜잭션이, 지금 실행 중인 모든 트랜잭션보다 먼저 끝났다(행의 `xmin`이 현재 스냅샷의 `xmin`보다 앞선다). 즉 그 행보다 먼저 시작해 아직 커밋하지 않은 트랜잭션이 없다. xid 비교는 `age()`로 해 32비트 xid 랩어라운드에도 맞다.
  - 결과적으로 이벤트가 만들어진 뒤 탐지까지 최소 10초, 주기를 더해 최대 20초쯤 걸린다. **번호를 건너뛰는 일은 없다.** 대가는 DB 서버(클러스터) 어디서든 오래 열린 트랜잭션이 있으면 그 시작 이후 이벤트의 탐지가 늦어지는 것이다(C.4). 이벤트를 잃지는 않고, 트랜잭션이 끝나면 따라잡는다.
- **여러 프로세스 보호(advisory lock)**: 배치 트랜잭션마다 `pg_try_advisory_xact_lock(detect.advisory_lock_key)`를 건다. 잠그지 못하면(다른 탐지기나 dev 수동 실행이 도는 중) 이번 회차를 건너뛰고 상태 메시지를 `다른 탐지기 프로세스가 실행 중이라 이번 회차를 건너뜀`으로 남긴다. 잠금은 커밋·롤백 때 자동으로 풀린다. 같은 프로세스 안은 `threading.Lock`으로 막는다.
- **규칙 읽기**: 배치마다 활성·미삭제 규칙을 새로 읽어 컴파일한다. 컴파일에 실패한 규칙(위험 정규식 등)은 로그(`탐지 규칙 #N '이름' 조건 오류로 건너뜀`)를 남기고 건너뛴다. 규칙 하나 때문에 전체 탐지가 멈추지 않는다.
- **오류**: 한 회차가 예외로 실패하면(DB 연결 끊김 등) 롤백되어 커서는 그대로이고, 상태를 `DEGRADED`로 기록한 뒤 다음 주기에 다시 한다.
- **설정값 형식 오류**: 탐지기가 읽는 정수 설정(`detect.*`)은 `settings.get_int()`로 읽는다. 키가 없거나 정수가 아니면 경고를 남기고 시드와 같은 기본값을 쓴다. 매 회차가 설정 오류로 멈추지 않게 한 것이다.
- **heartbeat**(`DETECTOR` 행): 별도 스레드가 `detect.heartbeat_sec`(10초)마다 갱신한다(탐지가 길어도 상태가 끊기지 않는다). 상태 `UP`/`DEGRADED`/`DOWN`, `message`는 마지막 실행 결과(`최근 실행: 이벤트 N건 처리, 위협 이벤트 M건 생성`). 이 행은 8장의 시스템 정보 화면(`GET /api/system/status`)이 보여 준다. DB에서도 본다(5.11).
- **종료**: `SIGINT`/`SIGTERM` → 현재 배치를 마치고 `DOWN`(`탐지기 종료`)을 기록한다. 파일 권한은 `umask 077`.
- **dev 수동 실행**: `services.detect.run_once(config)`는 같은 커서와 같은 잠금을 쓴다(5.7.4). 탐지기가 돌고 있으면 `skipped: true`로 바로 돌아온다.
- **대시보드 집계(6장)**: 한 회차에서 탐지가 끝나면 `dashboard.aggregate_safe`가 끝난 시간을 `stat_event_hourly`·`stat_raw_hourly`에 집계한다. 탐지와 다른 연결·트랜잭션이고 실패해도 탐지는 계속한다(6.4).

### 5.4 탐지 규칙

#### 5.4.1 detection_rule (TB_14)

| 컬럼 | 의미 |
|---|---|
| `name`, `description` | 이름(100자 이하, 필수), 설명(500자 이하) |
| `detect_method` | `CONDITION`(조건 기반) 또는 `THRESHOLD`(반복 행위). 코드에 이 두 가지뿐이다 |
| `log_type_code`, `event_type_code` | 이 유형의 이벤트에만 적용(NULL이면 제한 없음). 여러 유형은 `condition_expr`에 `in`으로 쓴다 |
| `condition_expr` | `{"all":[조건, ...]}` — 조건이 **모두** 맞아야 일치(AND) |
| `group_by` | `SOURCE_IP`, `USER_ACCOUNT`, `TARGET`. `THRESHOLD`는 필수 |
| `time_window_sec`, `threshold_count` | `THRESHOLD`만. 둘 다 0보다 커야 한다(DB CHECK 포함) |
| `severity` | `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO` |
| `suppress_sec` | 같은 규칙·같은 그룹 키의 재탐지 억제(초). 0이면 억제 없음 |
| `exceptions` | 예외 조건. 예: `{"source_ip":["192.0.2.0/28"],"user_account":["svc-scanner"]}` |
| `mitre_technique` | ATT&CK 기법(20자 이하) |
| `is_active`, `version` | 활성 여부, 수정할 때마다 +1 |
| `deleted_at` | 논리 삭제. 과거 탐지 근거를 지키려고 행을 남긴다 |

#### 5.4.2 조건과 연산자

조건은 `{"field": ..., "op": ..., "value": ...}`다.

- **field**: `event_type_code`, `log_type_code`, `target_id`, `source_ip`, `dest_ip`, `dest_port`, `user_account`, `host_name`, `event_time`, `message`, 또는 `extra.<키>`(정규화 이벤트의 `extra`). 값은 모두 문자열로 비교한다(`dest_port`, `target_id`는 숫자를 문자열로). 없는 값은 일치하지 않는다.

| op | 뜻 | value |
|---|---|---|
| `eq`, `ne` | 같다, 다르다 | 문자열(숫자·참거짓은 글자로 바꿔 비교) |
| `contains` | 포함한다 | 문자열. 필드 값 **앞 `detect.match_max_chars`(1,024)글자** 안에서만 찾는다 |
| `regex` | 정규식이 **어딘가에** 맞는다(`search`) | 정규식(문자열, 비어 있지 않음). 앞 1,024글자 안에서만 시험. 위험 정규식은 거절하고, 실행 시간은 `detect.regex_timeout_ms`(100ms)로 제한(5.9) |
| `in` | 목록 중 하나와 같다 | 배열(1개 이상, 200개 이하) |
| `between`, `not_between` | 숫자가 범위 안/밖. **반열림** `[시작, 끝)` | `"a-b"` (시작 < 끝) |
| `hour_between`, `hour_not_between` | `event_time`의 **KST 시(0–23)**가 범위 안/밖. 반열림: `"9-18"` = 09:00~17:59 | `"a-b"` (0 ≤ 시작 < 끝 ≤ 24) |

- `event_time`은 시각 범위 연산자로만 비교할 수 있고, 시각 범위 연산자는 `event_time`에만 쓴다.
- **`message`(1.2)**: 로그 원문 한 줄(`raw_log.raw_message`, Syslog 헤더 포함)이다. `contains`, `regex`로만 비교하며, 예외 필드로는 쓸 수 없다.
  - 파싱 규칙이 없어 `Syslog 기본 (헤더만)`이 받은 로그도 내용으로 탐지할 수 있다.
  - 이벤트 유형 없이 원문 조건만으로도 규칙을 만들 수 있다.
  - 원문 조건이 있는 활성 규칙이 있을 때만 탐지기가 원문을 함께 읽는다. 정규화 이벤트마다 `raw_log`를 PK(`raw_log_id`, `received_at`)로 한 건씩 찾는다.
  - 관측값에는 원문 앞 200글자만 남는다. 계정과 같은 민감 필드로 보아 VIEWER에게는 가린다.
  - 원문 전체와 어느 서버(수집 대상·호스트)에서 언제 나온 로그인지는 위협 상세의 관련 로그에서 본다.
- 이벤트 유형·로그 유형 제한은 조건과 **함께** 맞아야 한다. 그다음 **예외**에 하나라도 걸리면 제외한다.
- **예외(`exceptions`)**: 필드 → 값 목록. 필드 값이 목록 중 하나와 같으면 탐지에서 뺀다. `source_ip`, `dest_ip`는 CIDR(`192.0.2.0/28`)도 쓸 수 있다. `event_time`, `message`는 쓸 수 없다.
- 시각은 UTC로 저장하고 시 판단만 KST로 한다.
- **실행 때 규칙을 건너뛰는 경우**: `regex` 조건의 값이 문자열이 아니거나 비어 있으면(빈 정규식은 모든 값에 맞아 탐지가 열려 버린다), 길이가 `detect.regex_max_len`을 넘으면(등록 뒤 설정이 줄었거나 DB에 직접 넣은 규칙), 위험 정규식이면 그 규칙을 건너뛰고 로그에 남긴다.

#### 5.4.3 그룹 키 (`threat_event.group_key`)

| group_by | 그룹 키 | 예 |
|---|---|---|
| `SOURCE_IP` | 출발지 IP | `203.0.113.47` |
| `USER_ACCOUNT` | `계정@호스트`(호스트가 없으면 계정) | `deploy@db-01` |
| `TARGET` | 호스트명(없으면 `target-<대상 ID>`) | `db-01` |
| (없음, 조건 기반만) | 호스트명, 없으면 출발지 IP | |

키를 만들 수 없는 이벤트(출발지 IP가 없는 로그 등)는 **반복 행위 탐지에서 제외**한다. 누구의 반복인지 알 수 없고, 하나로 묶으면 서로 다른 출처가 합산되어 오탐이 되기 때문이다.

#### 5.4.4 기본 규칙 8개 (시드)

| 이름 | 방식 | 대상 | 조건 | 그룹 | 임계 | 등급 | 억제(초) | ATT&CK | 출처 |
|---|---|---|---|---|---|---|---|---|---|
| SSH 반복 인증 실패 | THRESHOLD | AUTH, `ssh_auth_failed` | (없음) | SOURCE_IP | 5분 > 10회 | CRITICAL | 600 | T1110 | 05 |
| 운영 시간 외 로그인 | CONDITION | AUTH, `ssh_login_success` | `event_time` hour_not_between `9-18` | USER_ACCOUNT | - | MEDIUM | 3600 | T1078 | 05 |
| sudo root 셸 실행 | CONDITION | AUTH, `sudo_exec` | `extra.USER` eq `root` AND `extra.COMMAND` regex `/bin/(ba)?sh` | USER_ACCOUNT | - | HIGH | 120 | T1548 | 05, 09 |
| 사용자 계정 생성·삭제·권한 변경 | CONDITION | SYSTEM | `event_type_code` in `user_created`, `user_deleted`, `usermod` | TARGET | - | HIGH | 120 | T1136 | 05, 09 |
| 감사 로그 설정 변경·서비스 중지 | CONDITION | SYSTEM | `event_type_code` in `auditd_stopped`, `audit_rule_changed` | TARGET | - | CRITICAL | 120 | T1562 | 05, 09 |
| 웹 관리자 경로 403 반복 | THRESHOLD | WEB, `http_403` | `extra.path` contains `/admin` | SOURCE_IP | 10분 > 20회 | LOW | 1800 | T1595 | 05 |
| SIEM 로그인 반복 실패 | THRESHOLD | AUTH, `siren_login_failed` | (없음) | SOURCE_IP | 5분 > 10회 | HIGH | 600 | T1110 | 08 |
| SIEM 로그 보관 기간 단축 | CONDITION | AUTH, `siren_retention_reduce` | (없음) | (없음) | - | HIGH | 0 | T1070 | 13 |

09가 시드 규칙에 하는 일:

- **감사 로그 규칙을 켠다.** 05는 이 규칙을 비활성으로 넣었다. 09는 **시드 그대로일 때만**(version 1, `updated_by` NULL, `updated_at = created_at`, 미삭제) 활성화한다. 관리자가 일부러 끄거나 고친 규칙은 다시 실행해도 덮어쓰지 않는다.
- **억제 120초.** 억제가 0이던 조건 기반 규칙 3개(sudo, 계정 변경, 감사)를 같은 조건(시드 그대로, 억제 0)일 때만 120초로 바꾼다. 같은 그룹 키에서 경보가 폭주하는 것을 막는다.

### 5.5 탐지 흐름

한 배치(`DetectionEngine._run_once`)는 이렇게 일한다.

1. `parse_cursor`의 `detector` 행을 `FOR UPDATE`로 읽는다(없으면 5.3의 첫 시작 규칙으로 만든다).
2. 커서 이후, 만든 지 `cursor_lag_sec`가 지난 이벤트를 `batch_size`건까지 읽는다. 없으면 끝.
3. 활성 규칙을 컴파일하고, 규칙마다 배치에서 `matches()`가 참인 이벤트(`hits`)를 모은다. `matches()`는 이벤트 유형 → 로그 유형 → 조건 전부 → 예외 없음 순서로 본다.
4. 방식에 따라 `_detect_condition` 또는 `_detect_threshold`.
5. 같은 트랜잭션에서 커서를 배치의 마지막 `event_id`로 옮긴다.

#### 조건 기반 (`CONDITION`)

일치한 이벤트마다 위협 이벤트 1건을 만든다. 단, 건너뛰는 경우가 둘 있다.

- 이 이벤트가 **이미 이 규칙의 근거로 연결**되어 있다(`already_linked`). 재처리 중복 방지.
- **억제**에 걸린다(5.5 아래 "억제"). 이때는 새 위협 대신 기존 위협에 붙인다.

근거(`evidence`)는 `{"cond": 조건 요약, "observed": 관측값}`이고 관측값은 조건 필드의 실제 값(`extra.COMMAND=/bin/bash`, `시각=2시`)이다.

#### 반복 행위 (`THRESHOLD`)

그룹 키별로 센다.

1. 배치에서 일치한 이벤트를 그룹 키로 묶는다(키가 없으면 제외). 그룹의 가장 늦은 `event_time`을 `latest`라 한다.
2. `latest` 시점까지 **이미 탐지**했으면(`detected_since`) 건너뛴다. 재처리 중복 방지.
3. 시간 창 `[latest - time_window_sec, latest]`의 이벤트를 **DB에서 다시 센다**(그룹 키 조건을 SQL에 넣어 그 그룹만, `ix_event_src_ip`·`ix_event_user` 인덱스 사용). 배치 밖의 이전 이벤트도 센다. 센 방법은 규칙에 따라 둘이다.
   - **조건·예외가 없는 규칙**(이벤트 유형·로그 유형·그룹 키만으로 판정이 같다): `count(*)`를 SQL로만 센다(`count_in_window`). 근거로 연결할 **최근 `MAX_LINKS`(500)건만** 읽는다. 창 안에 이벤트가 수만 건이어도 메모리에 올리지 않는다.
   - **조건·예외가 있는 규칙**: 판정을 파이썬이 해야 하므로 최근 순으로 `detect.window_scan_max`(10,000)건까지만 읽어 센다. 그 수에 닿으면 관측값에 `이상`이 붙는다(`10000회 이상 / 5분`).
4. 개수가 `threshold_count`를 **초과**(`>`)하면 탐지한다. 임계 10이면 11번째부터다(No 134).
5. 억제에 걸리면 만들지 않고, 창 이벤트 중 기존 위협의 마지막 시각 이후 것만 그 위협에 붙인다(`attach(newer_only=True)`). 아니면 위협 이벤트 1건을 만든다. 근거는 **최근 `MAX_LINKS`건만 연결**하고, `event_count`에는 **센 전체 개수**를 넣는다. 관측값은 `12회 / 5분` 형식이다.

#### 억제 (`suppress_sec`)

같은 규칙·같은 그룹 키로 `이벤트 시각 - suppress_sec` 이후에 이미 탐지한 위협이 있거나, 같은 배치에서 방금 만들었으면 새로 만들지 않는다. `suppress_sec`가 0이면 억제하지 않는다(매번 새 위협). 목적은 경보 폭주 방지다.

- **버리지 않고 붙인다(v1.4).** 억제에 걸린 이벤트는 가장 최근 위협(`threats.suppressing`)에 붙인다(`threats.attach`). 근거로 연결하고(위협당 `MAX_LINKS`까지) `event_count`·`first_event_time`·`last_event_time`을 갱신하며, 저장된 3줄 요약은 비워 상세를 열 때 다시 만든다. 경보는 새로 만들지 않고 상태·오탐 여부도 그대로이며 `updated_at`만 바꾼다. 경보 관리 목록에는 `반복 N회 · 마지막 HH:MM:SS`로 보인다. v1.3까지는 억제 시간 안의 이벤트를 위협에 연결하지 않았다(원본 로그에만 남았다).
- **처리 완료면 다시 알린다.** 붙일 대상 위협의 경보가 이미 `RESOLVED`면 `suppressing`이 `None`을 돌려주고, 억제 시간 안이어도 새 위협·경보(팝업 포함)를 만든다. 경보가 없는 위협(경보 정책 미충족)에는 그대로 붙인다.

- **시각 위조 방어(H2)**: 이전 탐지 판단은 `LEAST(last_event_time, detected_at)`를 쓰고, 배치 안의 억제 시각은 `min(event_time, 지금)`을 쓴다. 미래로 위조한 원문 시각이 억제나 "이미 탐지함"을 영구히 늘리지 못한다(3.6의 수신 시각 보정과 이중 방어).
- 억제 시간 상한은 `detect.suppress_max_sec`(86,400)다. 너무 길면 탐지가 사실상 꺼지기 때문이다.

#### 위협 생성 상한과 정규식 시간 초과

- **규칙당 실행당 상한**: 탐지 1회 실행(`run_all`) 동안 규칙 하나가 만들 수 있는 위협은 `detect.max_threats_per_rule_run`(50)건이다. 서로 다른 그룹 키(출발지 IP를 바꿔 가며 공격 등)로 경보가 쏟아지는 것을 막는다. 상한을 넘은 이벤트는 위협을 만들지 않고 **커서만 지나간다**(밀린 이벤트가 쌓이지 않게). 처음 넘을 때 경고 로그(`위협 생성 상한(50건) 도달`)를 한 번 남긴다.
- **정규식 시간 초과**: `regex` 조건은 `detect.regex_timeout_ms`(100ms) 안에 끝나야 한다. 넘으면 **불일치로 처리**하고 경고를 남긴다. 한 실행에서 한 규칙의 시간 초과가 `detect.regex_timeout_max_per_run`(3)번을 넘으면 **그 실행 동안 그 규칙을 건너뛴다**(다음 실행에서 다시 시도). 규칙 하나가 탐지기를 느리게 만드는 것을 막는다(5.9).

### 5.6 위협 이벤트와 경보

#### 5.6.1 위협 이벤트 생성 (`threats.create`)

한 트랜잭션에서 순서대로 한다.

1. **번호**: `threat_id`를 시퀀스에서 받고 `threat_no = EVT-<KST yyyymmdd>-<id 4자리>`(예: `EVT-20261130-0005`).
2. `threat_event` INSERT: 규칙 ID·버전(탐지 당시), 최초·마지막 이벤트 시각, 그룹 키(200자까지), 출발지 IP·계정·대상(마지막 이벤트 기준), 이벤트 수, 등급, `original_severity`(자동 부여 등급), `evidence`.
   - `evidence`에는 `cond`(조건 요약), `cond_viewer`(민감한 조건 값을 별표 세 개로 바꾼 요약), `observed`(관측값), `mask_group_key`(그룹 키를 VIEWER에게 숨길지)가 들어간다. **가림 판단을 탐지 당시 기준으로 저장**하므로 규칙을 나중에 고쳐도 그 위협의 가림은 바뀌지 않는다(5.8).
3. `threat_event_link`: 근거 이벤트를 **최근 500건**까지 연결한다(`MAX_LINKS`, 대량 공격 시 링크 폭증 방지). 반복 행위는 `event_count`에 센 전체 개수를 넣는다(연결 수와 다를 수 있다. 조건 있는 규칙은 `window_scan_max`가 상한).
4. 연결한 `normalized_event.severity`에 위협 등급을 반영한다. 이미 더 높은 등급이면 그대로 둔다(`max_severity`). 원천은 `threat_event.severity`다.
5. `alerts.create_from_threat`로 경보를 만든다(5.6.2).

**경보 제목**(`alert.title`)은 `규칙 이름 — 그룹 키 (관측값)`이다. 예: `SSH 반복 인증 실패 — 198.51.100.77 (12회 / 5분)`. 제목은 경보 목록에서 VIEWER에게도 보이므로 계정 값을 넣지 않는다(5.8).

#### 5.6.2 경보 생성과 정책

경보는 위협 이벤트와 1:1(`alert.threat_id`가 UNIQUE)이다. 등급별 경보 정책(`alert_policy`, 5행)의 `alert_mode`를 따른다.

| alert_mode | 동작 |
|---|---|
| `IMMEDIATE` | 즉시 생성 |
| `NONE` | 생성 안 함 |
| `THRESHOLD` | 같은 등급 위협 이벤트가 `threshold_window_sec` 안에 `threshold_count`건 이상이면 생성 |

초기값은 CRITICAL, HIGH, MEDIUM, LOW가 `IMMEDIATE`, INFO가 `NONE`이다. 이 정책을 바꾸는 API·화면은 아직 없다(DB를 직접 고친다). 경보가 생기지 않은 위협은 화면에 `경보 없음 (경보 정책)`으로 나온다.

생성할 때 `alert_no = ALT-<alert_id 4자리>`(예: `ALT-0005`), 상태 `NEW`, 제목은 300자까지, 처리 이력에 `STATUS` `NULL → NEW`(처리자 NULL = 시스템)를 남긴다.

**새 경보 팝업(v1.4, `App.jsx`)**: 로그인한 화면이면 어느 메뉴에 있든 새로 생긴 경보를 오른쪽 아래 팝업으로 띄운다. 경보가 만들어지는 등급(초기 정책상 LOW 이상, `IMMEDIATE`)에서만 뜬다. 등급 · 경보 번호 · 제목(출발지 수집 대상 이름 포함)과 `탐지: <장비 이름>`, 경보 관리 · 위협 상세 링크를 보여 준다. 색은 앱 테마의 반대(다크면 밝게, 라이트면 어둡게)이고 15초(`TOAST_MS`) 뒤 사라지며 한 번에 3개(`TOAST_MAX`)까지 보이고 나머지는 `외 N건`으로 묶는다. 억제에 걸려 기존 위협에 붙은 이벤트(5.5)는 새 경보가 아니므로 팝업도 없다.

#### 5.6.3 경보 상태 흐름

```mermaid
stateDiagram-v2
    [*] --> NEW: 탐지기가 생성
    NEW --> ACK: 확인
    ACK --> RESOLVED: 처리 완료
    RESOLVED --> [*]
```

- **한 단계씩만** 바꾼다. 건너뛰거나 되돌리면 409 `상태는 미확인 → 확인 → 처리 완료 순서로만 바꿀 수 있습니다. (현재: ...)`.
- `ACK`가 되면 `acked_at`, `RESOLVED`가 되면 `resolved_at`을 기록한다.
- **오탐(`is_false_positive`)은 상태와 별개**다. 어느 상태에서든 지정·해제할 수 있고, 같은 값이면 아무것도 하지 않는다. 사유(`comment`)는 1,000자 이하.
- 처리할 때 행을 `FOR UPDATE`로 잠가 동시에 두 사람이 같은 단계를 처리하지 못한다.
- **기록**: 상태 변경과 오탐은 `alert_history`(`STATUS`/`FALSE_POSITIVE`, 이전·이후 값, 처리자, 사유)에 남고, **관리자 작업 이력(`admin_audit_log`)에도** 남는다(메뉴 `경보 관리`). 감사 기록은 파서의 DB 감시가 `siren_admin_action` 이벤트로 만든다(3.9).

### 5.7 API 명세

모든 경로는 `/api` 아래이고 로그인이 필요하다(1.4). 오류는 `{"error": 문장}`이다. 변경 요청은 `application/json`이어야 하고 본문이 JSON이 아니면 400 `입력값을 확인하세요.`.

#### 5.7.1 탐지 규칙 `/api/rules`

| 메서드·경로 | 권한 | 설명 |
|---|---|---|
| GET `/rules` | 로그인 | 미삭제 규칙 전체(규칙 ID 순). 조건 요약 `condition_text` 포함 |
| GET `/rules/<id>` | 로그인 | 규칙 1건. 없거나 삭제됐으면 404 |
| POST `/rules` | **ADMIN** | 등록, 201. 활성 상태, version 1 |
| PUT `/rules/<id>` | **ADMIN** | 전체 수정. version +1, 이력에 `v1 → v2` |
| PATCH `/rules/<id>/active` | **ADMIN** | 본문 `{"is_active": true\|false}` (불리언이 아니면 400) |
| DELETE `/rules/<id>` | **ADMIN** | 논리 삭제, 204 |

등록·수정 본문(키는 snake_case):

```json
{
  "name": "SSH 반복 인증 실패", "description": "무차별 대입 시도",
  "detect_method": "THRESHOLD", "log_type_code": "AUTH", "event_type_code": "ssh_auth_failed",
  "conditions": [{"field": "extra.src_port", "op": "regex", "value": "^5\\d{4}$"}],
  "group_by": "SOURCE_IP", "time_window_sec": 300, "threshold_count": 10,
  "severity": "CRITICAL", "suppress_sec": 600,
  "exceptions": {"source_ip": ["192.0.2.0/28"]}, "mitre_technique": "T1110"
}
```

응답은 저장된 규칙(`rule_id`, 위 필드, `conditions`, `exceptions`, `is_active`, `version`, `condition_text`, 만든·고친 사람과 시각)이다. 쓰기는 모두 `admin_audit_log`에 기록한다(메뉴 `위협 탐지 규칙`, 이전·이후 값).

검증(400, 5.9에 한계값):

- 이름 필수·100자, 설명 500자, ATT&CK 20자
- `detect_method` ∈ {CONDITION, THRESHOLD}, `severity` ∈ 5등급
- 알 수 없는 `log_type_code`, `event_type_code`, `group_by`
- `time_window_sec`, `threshold_count` 정수·1 이상, `suppress_sec` 정수·0 이상
- 조건 필드·연산자, 범위 형식(`"9-18"`), 시각 범위, 정규식
- `THRESHOLD`: 그룹 기준·시간 창·임계 횟수 필수, **이벤트 유형 또는 로그 유형 중 하나 필수**
- `CONDITION`: 이벤트 유형 또는 조건 하나 이상 필수
- 예외 조건: 쓸 수 있는 필드, 값은 문자열 목록
- 403 `관리자(ADMIN)만 변경할 수 있습니다.`(ANALYST·VIEWER), 401(사용자 불명)

#### 5.7.2 탐지 결과 `/api/threats`

| 메서드·경로 | 설명 |
|---|---|
| GET `/threats?rule_id=&severity=&page=&size=` | 목록, 최신 탐지순. `{content, total, page, size}`. 알 수 없는 `severity` 또는 숫자 아닌 `rule_id`는 400. `page × size ≤ 1,000,000`(초과 400), `size` 최대 200 |
| GET `/threats/<id>?logs=N` | 탐지 근거와 관련 로그. `logs`는 기본 3, 1~100. 없으면 404 |

목록 항목: `threat_id`, `threat_no`, `detected_at`, `rule_id`, `rule_name`, `group_key`, `group_key_masked`, `severity`, `event_count`.

상세:

```json
{
  "threat": { "...목록 항목..." },
  "rule_version": 1, "original_severity": "CRITICAL",
  "first_event_time": "...", "last_event_time": "...",
  "evidence": { "cond": "ssh_auth_failed > 10회 / 5분 · 출발지 IP", "cond_masked": false, "observed": "12회 / 5분", "observed_masked": false },
  "alert": { "alert_id": 5, "alert_no": "ALT-0005", "status": "NEW", "is_false_positive": false },
  "linked_log_count": 12,
  "logs": [{ "event_id": 0, "event_time": "...", "event_type_code": "...", "host_name": "...",
             "source_ip": "...", "user_account": "...", "raw_message": "...", "masked": false }]
}
```

`alert`는 경보 정책 때문에 경보가 없으면 `null`이다. `logs`는 최근순이다.

#### 5.7.3 경보 `/api/alerts`

| 메서드·경로 | 권한 | 설명 |
|---|---|---|
| GET `/alerts` | 로그인 | 목록·검색. 쿼리: `status`(NEW/ACK/RESOLVED), `severity`, `is_false_positive`(true/false), `from`, `to`(KST 날짜, 종료일 포함), `page`, `size`. 최신순 |
| GET `/alerts/summary` | 로그인 | 상태별 건수(`total`, `new_count`, `ack_count`, `resolved_count`, `false_positive_count`). 등급·기간 조건만 적용하고 상태·오탐 조건은 무시 |
| GET `/alerts/<id>` | 로그인 | 1건. 없으면 404 |
| GET `/alerts/<id>/history` | 로그인 | 처리 이력(오래된 순). `actor_id`가 null이면 시스템 |
| PATCH `/alerts/<id>/status` | ADMIN·ANALYST | 본문 `{"status": "ACK"\|"RESOLVED"}`. 순서를 어기면 409 |
| PATCH `/alerts/<id>/false-positive` | ADMIN·ANALYST | 본문 `{"is_false_positive": true\|false, "comment": "사유(선택)"}`. 불리언이 아니면 400. **`is_false_positive`를 빼면 `false`(해제)로 처리한다** |

경보 항목: `alert_id`, `alert_no`, `created_at`, `severity`, `title`, `threat_id`, `threat_no`, `rule_id`, `rule_name`, `status`, `is_false_positive`, `acked_at`, `resolved_at`. 잘못된 `status`·`severity`·날짜 형식(`YYYY-MM-DD`)은 400. VIEWER가 PATCH하면 403 `조회 전용 계정은 변경할 수 없습니다.`.

#### 5.7.4 개발용 `/api/dev/*`

`APP_PROFILE=dev`일 때만 등록되고 ADMIN만 쓴다(전역 가드).

| 경로 | 설명 |
|---|---|
| POST `/dev/simulate/<시나리오>` | `ssh-bruteforce`(15건), `sudo-root`, `offhours-login`, `user-created`, `web-admin-scan`(25건). 시험 대상(`dev-bastion`, `dev-db-01`, `dev-web-01`)을 만들고 `raw_log`와 `normalized_event`를 직접 넣는다. 응답 `{scenario, inserted}` |
| POST `/dev/detect` | 탐지 1회 즉시 실행(`run_once`). 응답 `{processed, created, last_event_id, skipped}` |

- **시험 대상 이름에 `dev-` 접두어**를 붙이고 **비활성**(`is_active=FALSE`)으로 만든다. 실제 장비와 IP가 겹쳐도 수집기가 이 대상으로 진짜 로그를 받지 않게 한다.
- `simulate`로 넣은 이벤트는 만든 지 10초(`cursor_lag_sec`)가 지나야 탐지된다. 바로 `detect`를 부르면 `processed: 0`일 수 있다(코드에서 읽은 동작이다. 실행해 보지 않았다).
- 이 경로는 개발 도구다. 운영 프로필에서는 등록되지 않는다.

### 5.8 권한과 VIEWER 마스킹

| 기능 | ADMIN | ANALYST | VIEWER |
|---|---|---|---|
| 규칙·위협·경보 조회 | O | O | O |
| 규칙 등록·수정·활성화·삭제 | O | X | X |
| 경보 상태 변경·오탐 지정 | O | O | X |
| 위협 상세의 원문·계정·관측값 | O | O | X (마스킹) |

규칙은 설정이므로 ADMIN만 바꾼다(3장 Q15와 같은 원칙). 경보 처리는 분석가의 일이라 ANALYST도 한다.

**마스킹**은 3장과 같은 판정 함수(`can_see_raw`: ADMIN·ANALYST만 참, 사용자를 모르면 거짓 = fail-closed)를 쓴다. 이유는 같다. 로그인 실패 줄의 사용자명 칸에 잘못 친 비밀번호가 들어 있을 수 있고, `extra`에 URL 토큰이나 sudo 인자가 들어 있을 수 있다.

| 위치 | VIEWER에게 보이는 것 |
|---|---|
| 위협 상세 `logs[].raw_message` | `null`, `masked: true`. 화면은 "원문은 분석가 이상만 볼 수 있습니다" |
| 위협 상세 `logs[].user_account` | 로그인 실패 계열 이벤트(`ssh_invalid_user`, `ssh_auth_failed`, `pam_auth_failure`, `siren_login_failed`, `siren_account_locked`)면 `null`, `user_masked: true` |
| 위협 `group_key` | 그룹 기준이 `USER_ACCOUNT`이고 규칙의 이벤트 유형이 로그인 실패 계열이거나 **지정되지 않았으면**(NULL, fail-closed) `null`, `group_key_masked: true`. 화면은 `(숨김)`. 탐지 당시 `evidence.mask_group_key`가 참이거나 **지금** 규칙 기준이 숨기라고 하면 숨긴다(둘 중 하나라도) |
| 위협 `evidence.observed` | 관측값에 `user_account`나 **허용 목록 밖의 `extra.<키>`**가 있으면 `null`, `observed_masked: true` |
| 위협 `evidence.cond`(조건 요약) | 탐지 때 만든 가린 요약(`cond_viewer`)을 보여 준다. 계정·허용 목록 밖 `extra` 조건의 **값**은 `***`이고, 원래 요약과 다르면 `cond_masked: true`. `cond_viewer`가 없는 예전 위협은 민감 필드가 요약에 보이면 통째로 `null`(`cond_masked: true`) |
| 경보 `title` | 마스킹하지 않는다. 대신 **만들 때** 계정을 넣지 않는다: 그룹 기준이 `USER_ACCOUNT`이거나 로그인 실패 계열이면 `계정 기준 (호스트 X)`/`(IP X)`로 쓰고, 관측값에 계정이 들어가는 조건이면 관측값을 뺀다 |

`extra`의 허용 키(`VIEWER_EXTRA_KEYS`)는 3.8.1과 같다(`program`, `pid`, `repeat`, `repeat_index`, `repeat_truncated`, `time_skew_sec`, `claimed_time`, `action`, `menu`, `reason`). 새 키는 기본으로 숨겨진다.

### 5.9 입력 검증과 ReDoS 방어

**ReDoS**는 정규식이 특정 입력에서 기하급수적으로 느려지는 현상이다(66단계). 탐지 규칙의 `regex` 조건은 관리자가 화면에서 넣고, 대상 문자열(`extra`의 값 등)은 공격자가 만들 수 있다. 그래서 겹겹이 막는다.

| 방어 | 위치 | 내용 |
|---|---|---|
| 별도 프로세스 | 탐지기 | 정규식이 느려져도 웹 서버는 멈추지 않는다(보강 전에는 웹 안에서 돌아 웹이 멈췄다) |
| **실행 시간 제한** | 실행 | 관리자 정규식은 `regex` 모듈로 컴파일하고 1회 실행을 `detect.regex_timeout_ms`(100ms)로 제한한다. 넘으면 **불일치**로 처리하고, 한 실행에서 `detect.regex_timeout_max_per_run`(3)번을 넘으면 그 규칙을 그 실행 동안 건너뛴다 |
| 길이 상한 | 등록 + 실행 | 정규식 `detect.regex_max_len`(256)글자 이하, 컴파일 오류는 400. 실행 때도 다시 확인한다 |
| 값 검사 | 실행 | 정규식 값이 문자열이 아니거나 비어 있으면 규칙을 건너뛴다(빈 정규식은 모든 값에 맞는다) |
| **위험 정규식 거절** | 등록 | `dangerous_regex()`가 참이면 400 `탐지 시간이 폭증할 수 있는 정규식입니다(중첩 반복). 패턴을 단순하게 바꾸세요` |
| **위험 정규식 거절** | 실행 | 이미 저장된 규칙도 컴파일 때 같은 함수로 검사한다. 위험하면 그 규칙을 **건너뛰고** 로그에 남긴다. "등록은 되는데 실행은 안 됨"이 없도록 한 함수를 공용한다 |
| 대상 길이 상한 | 실행 | `contains`·`regex`는 필드 값 앞 `detect.match_max_chars`(1,024)글자만 본다 |

`dangerous_regex()`는 정규식 구문 분석 결과(`re._parser`, 3.10 이하는 `sre_parse`)를 걷는다. 무제한 반복(`*`, `+`, `{n,}`) **안에** ① 또 다른 반복(최대 2회 이상)이 있거나 ② 빈 선택지나 첫 요소가 같은 선택지가 있으면 위험으로 본다.

| 거절 | 통과 |
|---|---|
| `(a+)+`, `(a*)*`, `(a+)*`, `(a{2,})+`, `(a\|a)*`, `(a\|aa)+`, `(.*a)+`, `((ab)+)*`, `(\d+\s?)+$` | `\d+\s+\w+`, `(\d{1,3}\.){3}\d{1,3}`, `(a\|b)*c`, `(ab\|ac)+`, `[a-z]+@[a-z]+`, `sudo: .* COMMAND=/bin/(ba)?sh` |

`python -m services.rules`로 이 목록을 자가 확인할 수 있다(`ok`가 나오면 통과).

**판별기가 놓치는 모양은 시간 제한이 막는다.** 예를 들어 `(.*?,){20}z`는 `dangerous_regex()`를 **통과**한다(반복이 유한하고, 안쪽이 무제한 반복이지만 바깥이 무제한이 아니라서). 그런데 쉼표가 많고 `z`가 없는 입력에서는 오래 걸린다. 이런 규칙은 등록되지만 실행 때 100ms를 넘으면 불일치로 처리되고, 3번을 넘으면 그 실행 동안 건너뛴다. 판별기(등록 전에 알려 주는 안전망)와 시간 제한(실행 때 확실히 자르는 안전망)은 서로 보완한다.

등록 검증(`services/rules.py`)은 아직 표준 `re`로 컴파일한다. 실행은 `regex` 모듈이다. 두 모듈의 문법은 거의 같지만 `regex`에만 있는 구문은 등록에서 오류가 날 수 있고, 반대로 `re`가 받는 모든 패턴을 `regex`가 같게 해석한다고 보장하지는 않는다. 실행 때 컴파일 오류(`regex.error` 포함)가 나면 그 규칙은 건너뛰고 로그에 남는다.

그 밖의 상한(앞의 다섯 개는 규칙 등록·수정 때 검증, 나머지는 실행 때 적용. 모두 `system_setting`):

| 상한 | 설정 키 | 기본 |
|---|---|---|
| 시간 창(THRESHOLD) | `detect.time_window_max_sec` | 86,400초 |
| 중복 억제 시간 | `detect.suppress_max_sec` | 86,400초 |
| 조건 개수 | `detect.rule_conditions_max` | 20개 |
| `in` 목록 길이 | `detect.in_list_max` | 200개 |
| 정규식 길이 | `detect.regex_max_len` | 256글자 |
| 정규식 실행 시간 | `detect.regex_timeout_ms` | 100ms |
| 정규식 시간 초과 허용 | `detect.regex_timeout_max_per_run` | 3회(실행당 규칙별) |
| 규칙당 실행당 위협 생성 | `detect.max_threats_per_rule_run` | 50건 |
| 조건 있는 반복 행위의 창 읽기 | `detect.window_scan_max` | 10,000건 |

파서의 규칙 정규식도 같은 방식이다. `parse.regex_timeout_ms`(100ms)를 넘으면 program·match 패턴은 그 규칙 불일치(다음 규칙으로)로, 필드 추출 패턴은 `REGEX_TIMEOUT` 파싱 실패로 처리한다(3장 C.3).

시간 창이 길수록 탐지 1회에 읽는 이벤트가 늘고, 조건이 많을수록 이벤트마다 평가 비용이 늘기 때문이다. 유형 지정이 없는 반복 행위 규칙은 시간 창 안의 **모든** 이벤트를 읽게 되어 등록 자체를 거절한다.

### 5.10 설계 근거

| 결정 | 이유 |
|---|---|
| **탐지기를 별도 프로세스로(D3)** | 웹 안에서 돌리면 규칙의 정규식 하나가 웹 서버를 멈췄다(재현됨). 수집기·파서와 같은 구조로 분리해 웹 재시작과 탐지를 독립시킨다. Flask 앱이 없고 DB로만 만난다 |
| **커서를 DB에, 위협과 같은 트랜잭션에(D5)** | 메모리 커서는 재시작하면 사라져 놓치거나 중복했다. DB에 두고 결과와 함께 커밋하면 실패는 통째로 롤백되고 중복도 없다 |
| **커서 지연 `cursor_lag_sec`(M3)** | `event_id`는 INSERT 때 받고 커밋은 늦을 수 있다. 짧은 트랜잭션의 늦은 커밋을 건너뛰지 않으려고 10초 지난 것만 읽는다. 대가는 탐지 지연 |
| **advisory lock(M3)** | 탐지기를 둘 띄우거나 dev 수동 실행과 겹쳐도 한 곳만 처리해 위협이 중복되지 않는다. 트랜잭션 단위라 죽어도 자동으로 풀린다 |
| **임계값은 초과(`>`)** | 기능정의서 No 134. "10회 이상"이 아니라 "10회 초과" |
| **그룹 키 없는 이벤트는 반복 행위에서 제외(L3)** | 하나로 묶으면 서로 다른 출처가 합산되어 오탐이 된다 |
| **시간 창 이벤트를 SQL로 읽는다(M1)** | 배치 밖의 과거 이벤트도 세야 한다. 그룹 키를 SQL에 넣어 그 그룹만 읽고, 정확한 판정은 Python이 다시 한다(정확성 유지) |
| **규칙 변경은 ADMIN만(D1)** | 규칙은 설정이다. ANALYST가 규칙을 끄거나 고치면 탐지를 무력화할 수 있다 |
| **위험 정규식 거절을 등록·실행 양쪽에(H1)** | 등록만 막으면 DB에 직접 넣은 규칙이 남고, 실행만 막으면 거절 사유를 알 수 없다. 한 함수를 공용한다 |
| **정규식 실행 시간 제한(Q19 a)** | 판별기는 휴리스틱이라 `(.*?,){20}z` 같은 모양을 놓친다. `regex` 모듈의 `timeout=`으로 실행 때 100ms에서 자른다. 시간 초과는 불일치로 보고, 잦으면 그 실행 동안 규칙을 건너뛴다. 새 의존성(`regex`)이 필요하다 |
| **준비된 이벤트만, 번호순 앞부분만 읽는다(커서 건너뜀)** | 만든 지 10초만 보면 10초 넘게 걸린 트랜잭션의 낮은 번호를 놓칠 수 있었다. `xmin` 스냅샷으로 "먼저 시작한 미커밋 트랜잭션이 없는" 행만 처리해 건너뜀을 없앴다. 대가는 오래 열린 트랜잭션이 있으면 탐지가 늦어지는 것 |
| **개수는 SQL로, 근거는 최근 500건만(창 전체 읽기)** | 시간 창 안의 이벤트를 모두 메모리에 올리면 공격 때 탐지기가 느려졌다. 조건 없는 규칙은 `count(*)`, 조건 있는 규칙은 최근 `window_scan_max`건까지만 읽는다 |
| **규칙당 실행당 위협 상한(경보 폭주)** | 그룹 키를 바꿔 가며 공격하면 위협·경보가 수천 건 만들어질 수 있었다. 규칙당 50건에서 멈추고 커서는 지나간다 |
| **가림 정보를 탐지 때 저장(VIEWER 가림)** | 규칙이 나중에 바뀌면 지금 규칙 기준으로 판단해 숨김이 풀렸다. `mask_group_key`, `cond_viewer`를 근거에 저장한다 |
| **빈·비문자열 정규식은 건너뜀(fail-open)** | 빈 정규식은 모든 값에 맞아 규칙이 모든 이벤트를 잡거나 예외 규칙이 모든 것을 가렸다. 실행 때 건너뛴다 |
| **정수 설정은 `get_int`로(설정 형식 오류)** | 설정이 잘못되면 매 회차가 예외로 멈췄다. 경고를 남기고 기본값으로 계속한다 |
| **감사 기능 무력화 규칙을 켠다(M2)** | 가장 위험한 행위(T1562)를 가장 먼저 잡아야 하는데 기본으로 꺼져 있었다 |
| **억제 120초(D2)** | 억제 0초인 조건 기반 규칙은 같은 그룹 키에서 이벤트마다 경보를 만들어 폭주했다 |
| **VIEWER 마스킹(M4)** | 위협 상세가 원문·계정을 그대로 보여 3장의 마스킹을 우회했다. 같은 판정 함수를 공용으로 옮겼다 |
| **경보 처리 감사(L6)** | 누가 경보를 닫았는지 관리자 이력에 남아야 한다. 같은 이벤트가 자체 이벤트(`siren_admin_action`)가 된다 |
| **페이지 검증(L1)** | 큰 OFFSET으로 DB를 오래 훑는 요청을 막는다(`page × size ≤ 10^6`) |
| **dev 시험 대상에 접두어·비활성(L7)** | 시험 데이터가 실제 수집 대상과 섞이지 않게 |

#### 보안 점검 대응 요약

| 항목 | 문제 | 대응 |
|---|---|---|
| D1 | ANALYST·VIEWER가 규칙을 바꿀 수 있었다 | 규칙 쓰기 ADMIN 전용(5.7.1), 화면은 ADMIN에게만 폼 표시 |
| D2 | 조건 기반 규칙의 경보 폭주 | 억제 120초(09) |
| D3 | 웹 안 탐지 스레드: 정규식 폭주가 웹을 멈춤 | 별도 프로세스(5.3) |
| D5 | 메모리 커서 | DB 커서, 같은 트랜잭션(5.3) |
| H1 | ReDoS | 위험 정규식 거절(등록·실행), 길이 상한, 대상 길이 상한(5.9) |
| H2 | 미래 시각으로 억제 영구화 | `LEAST`/`min`(5.5) |
| M1 | 시간 창 전체 읽기 | 그룹 키를 SQL에(5.5) |
| M2 | 감사 무력화 규칙이 꺼져 있음 | 시드 그대로일 때만 켬(09) |
| M3 | 커밋 순서 차이로 이벤트 누락, 중복 실행 | `cursor_lag_sec`, advisory lock(5.3) |
| M4 | 위협 상세로 원문·계정 노출 | VIEWER 마스킹(5.8) |
| L1 | 큰 OFFSET | `page × size` 검증 |
| L3 | 그룹 키 없는 이벤트 합산 | 제외(5.4.3) |
| L5 | 규칙 크기 무제한 | 입력 상한 5종(5.9) |
| L6 | 경보 처리 기록 없음 | `admin_audit_log` 기록(5.6.3) |
| L7 | dev 시험 데이터가 실제 대상과 섞임 | `dev-` 접두어, 비활성 대상(5.7.4) |
| Q19 a | 위험 정규식 판별은 휴리스틱이라 놓치는 모양이 있다, 실행 시간 제한 없음 | `regex` 모듈 `timeout`(탐지·파싱), 규칙 건너뜀(5.9) |
| 커서 건너뜀 | 오래 걸린 트랜잭션의 낮은 번호 이벤트를 영영 놓침 | 번호순 준비된 앞부분만, `xmin` 스냅샷(5.3) |
| 창 전체 읽기 | 시간 창의 모든 이벤트를 메모리에 올림 | SQL `count`, 최근 `MAX_LINKS`건, `window_scan_max`(5.5) |
| 경보 폭주 | 그룹 키를 바꿔 가며 공격하면 위협이 무한정 생성됨 | `detect.max_threats_per_rule_run`(5.5) |
| VIEWER 가림 | 근거의 조건 요약이 노출됨, 규칙을 바꾸면 숨김이 풀림 | `cond_viewer`, `mask_group_key`를 탐지 때 저장(5.8) |
| fail-open | 비문자열·빈 정규식이 모든 값에 일치 | 실행 때 규칙 건너뜀, `regex_max_len` 재확인(5.4.2) |
| 설정 형식 오류 | 정수가 아닌 설정으로 탐지기가 멈춤 | `settings.get_int` 기본값 대체(5.3) |

### 5.11 운영

#### 실행·종료

```
(.venv) user@vm:~/바탕화면/capstone/backend$ setsid nohup .venv/bin/python -m detector >> ~/detector.log 2>&1 &
```

수집기(`python -m collector`), 파서(`python -m parser`), 탐지기(`python -m detector`)가 각각 따로 돈다. 순서는 상관없다. 탐지기가 꺼져 있으면 이벤트가 쌓이고, 켜면 커서 이후부터 따라잡는다(소급 범위 60분은 커서가 없는 첫 시작에만 쓴다). 종료는 `Ctrl+C` 또는 `SIGTERM`이다. 서비스로 돌릴 때는 2.8.3의 systemd 예시와 같은 형태로 유닛을 만든다(검증하지 않음).

#### DB 적용

```
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh siren_db 09 99
```

09는 05, 06, 08(`parse_cursor`) 다음에 실행하고, 여러 번 실행해도 안전하다(설정값은 이미 있으면 유지, 시드 규칙 보정은 손대지 않은 규칙에만). `init_db.sh`의 전체 목록(`--test` 포함)은 `01 02 04 05 06 07 08 09 99`다.

#### 상태 확인

```
siren_db=> SELECT service_code, status, message, last_heartbeat_at FROM service_status WHERE service_code = 'DETECTOR';
siren_db=> SELECT name, last_id, updated_at FROM parse_cursor WHERE name = 'detector';
```

- `DETECTOR`가 `UP`이고 `last_heartbeat_at`이 10~20초 안이면 살아 있다. `DEGRADED`면 직전 회차가 실패한 것이다(`~/detector.log`의 Traceback). `DOWN`이면 종료된 것이다.
- 탐지기 로그에는 위협을 만든 회차에만 `탐지 완료: 이벤트 N건 처리, 위협 이벤트 M건 생성`이 남는다.
- 이벤트가 쌓이는데 `last_id`가 멈춰 있으면 탐지기가 꺼졌거나 `skipped`(다른 프로세스가 잠금을 가짐)다.

### 5.12 검증 결과 (개발 VM, 2026-11-30 직접 실행)

- 프로세스 세 개를 모두 띄웠다: `python -m collector`, `python -m parser`, `python -m detector`(각각 `setsid nohup .venv/bin/python -m detector >> ~/detector.log 2>&1 &` 형태).
- **e2e**: 같은 IP에서 SSH 인증 실패 줄을 12번 보냈다.

```
user@vm:~$ logger -p authpriv.info -t "sshd[41]" "Failed password for invalid user test1 from 198.51.100.77 port 501 ssh2"     # 12회 반복
```

- 약 30초 뒤 탐지기 로그에 `탐지 완료: 이벤트 88건 처리, 위협 이벤트 1건 생성`이 남았다.
- 위협 이벤트 `EVT-20261130-0005`와 경보 `ALT-0005`(CRITICAL)가 만들어졌다. 제목은 `SSH 반복 인증 실패 — 198.51.100.77 (12회 / 5분)`이다.
- `service_status`의 `DETECTOR`가 `UP`이었고, `parse_cursor`의 `detector` 값이 앞으로 움직였다.
- 약 30초는 수집·파싱 시간에 커서 지연(10초)과 탐지 주기(10초)가 더해진 값으로 보인다(대략적인 설명이며 구간별로 재 보지는 않았다).
- **보안 재점검 뒤 두 번째 e2e**(2026-11-30 10:12, 새 코드): `203.0.113.45`에서 SSH 실패 12건을 보냈고 경보 `ALT-0006`(CRITICAL)이 만들어졌다.
- **단위 테스트**: pytest 584 passed, 2 skipped(전달받은 결과이고 이 문서를 쓰면서 직접 돌리지는 않았다). 영역 5 테스트는 `test_detect_h2.py`, `test_detect_engine.py`, `test_detect_api.py`다.

VIEWER 마스킹과 규칙 ADMIN 전용은 코드로 읽어 확인했고(테스트 통과는 위), 화면에서 실제로 눌러 보는 시험은 따로 하지 않았다.

---

## 6장 통합 대시보드

기능정의서 2차 No 153–186(영역 6). 로그인 직후 첫 화면이다. 수집 현황, 이벤트 수와 위험 등급 분포, 시간별 추이, 공격 유형·공격 IP 순위, 최근 위협과 경보를 한 화면에 모아 보여 준다. 위젯마다 원천 테이블이 다르고(6.3), 큰 테이블을 매번 훑지 않도록 **시간별 사전 집계**(6.4)를 쓴다. 집계는 탐지기 프로세스(`python -m detector`)가 맡고, 웹은 읽기만 한다. 4·5장이 만든 위협·경보를 읽으므로 두 장을 먼저 읽는 편이 쉽다.

> 이 장은 `feature/dashboard` 브랜치의 커밋하지 않은 변경 상태를 읽고 썼다. 코드와 이 문서가 다르면 코드를 기준으로 한다.
> 개발 VM에서 확인한 것(2026-11-30): 재작업 뒤 탐지기를 재시작하자 회차마다 `대시보드 시간별 집계 2시간 완료`가 남았다. 전체 pytest는 694 passed, 2 skipped다(6.12). 화면을 눌러 보는 시험은 따로 하지 않았다.

### 6.1 개요와 기능정의서 매핑

코드에는 No 표기가 없어 위젯 단위로 묶어 적는다(No와의 정확한 대응은 추정).

| 기능정의서 No(153–186) | 기능 | 구현 위치 |
|---|---|---|
| 요약 지표 | 수집 건수, 이벤트 수, 미확인 경보 수 | `GET /api/dashboard`의 `collect`, `events`, `alerts` |
| 위험 등급 | 등급별 이벤트 분포 | `events.by_severity` |
| 추이 | 기간별 이벤트 추이(5분·시간·일) | `trend`, `trend_daily` |
| 공격 | 공격 유형 TOP, 공격 IP TOP | `attack_types`, `top_ips` |
| 최근 항목 | 최근 위협 이벤트, 최근 경보 | `recent_threats`, `recent_alerts` |
| 화면 설정 | 기간 선택, 위젯 표시, 자동 새로 고침 | `/api/dashboard/preferences`, `refresh_sec`, `user_preference` |

명세 외 추가: 시간별 사전 집계와 백필(시각별 상태·재시도·늦은 이벤트 감지), 다시 집계 명령(`dashboard-rebuild`), 결과 캐시와 동시 계산 상한, 위젯 키 허용 목록, VIEWER 계정·경보 제목 가림.

결정 사항(사용자 승인, 6.10): 위젯별 원천 구분(Q1), 시간별 사전 집계와 TB_23 변형(Q2), 30초 폴링(Q3), 화면 설정 저장(Q4), 라이브러리 없는 SVG·CSS 차트(Q5).

### 6.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `services/dashboard.py` | 시간별 집계(`_aggregate`, `aggregate_pending`, `aggregate_safe`, `rebuild`, 늦은 이벤트 감지 `_mark_dirty`, 잠금 `_lock`), 집계·실시간 구분(`_split`, `_live_union`), 위젯 데이터(`get`, 캐시·동시 상한, `_compute`), 화면 설정(`preferences`, `save_preferences`) |
| `routes/dashboard.py` | `/api/dashboard`, `/api/dashboard/preferences`, CLI `dashboard-rebuild` |
| `detector/__main__.py` | 한 회차 = 탐지(`engine.run_all`) 뒤에 `dashboard.aggregate_safe`. 집계는 별도 연결·트랜잭션이고 실패해도 탐지는 계속 |
| `database/11_dashboard.sql` | `user_preference`(TB_22), `stat_event_hourly`(TB_23), `stat_raw_hourly`, `stat_hour_state`, 인덱스 `ix_raw_log_received`·`ix_event_created`, 옛 커서 행(`dashboard_stat`, `dashboard_stat_from`) 삭제, 설정값 16개 (여러 번 실행해도 안전) |
| `database/init_db.sh` | `ALL`에 `11` 추가 |
| `run.py` | `dashboard` Blueprint와 CLI 등록 |
| `tests/test_dashboard.py`, `test_dashboard2.py` | 영역 6 테스트 |

#### 프론트 (`frontend/src/pages/`)

| 파일 | 역할 |
|---|---|
| `DashboardPage.jsx` | 대시보드 화면. 6.8 |

### 6.3 위젯과 데이터 원천 (Q1)

한 숫자를 어디서 세느냐에 따라 뜻이 달라진다. 위젯마다 원천을 정했다.

| 위젯 | 원천 | 기준 시각 | 제외·특이점 |
|---|---|---|---|
| 수집 건수(대상별) | `raw_log` (집계 `stat_raw_hourly`) | `received_at` | **삭제된 대상**(`deleted_at`)과 **내부 대상**(SIEM 자체 기록)은 뺀다. 수집 화면(2장)과 같다. 건수 0인 대상도 목록에 나온다 |
| 이벤트 총수, 위험 등급 분포, 추이 | `normalized_event` (집계 `stat_event_hourly`) | `event_time` | 등급이 비어 있으면 `NONE`으로 세어 **총수에는 포함, 등급 분포에는 제외** |
| 공격 유형 TOP | `normalized_event`의 유형별 건수 × `event_type.attack_type` | `event_time` | `attack_type`이 **NULL이면 제외**(04의 "공격 통계 제외" 정의). 유형 이름은 `attack_type` 값 그대로 |
| 주요 공격 IP TOP | `threat_event` | `detected_at` | 출발지 IP가 있는 위협만. 이벤트가 아니라 **위협 수**로 센다 |
| 최근 위협 이벤트 | `threat_event` | `detected_at` | 최근순 `dashboard.recent_limit`(10)건 |
| 최근 경보 | `alert` | `created_at` | 최근순 `dashboard.recent_limit`(10)건 |
| 미확인 경보 수(`alerts.new_count`) | `alert` | 없음 | `status = 'NEW'` **전부**. **기간과 무관**하다(오래된 미확인도 센다) |

- 이벤트 위젯은 `event_time`, 위협·경보 위젯은 탐지·생성 시각을 쓰므로 같은 기간이어도 서로 다른 시각 축이다(예: 오래된 로그를 올리면 이벤트 추이는 과거 칸에, 위협은 지금 칸에 잡힌다).
- 공격 IP TOP은 이벤트 수가 아니라 위협 수다. 한 IP의 이벤트 1만 건이 위협 1건이면 1이다. 이벤트를 세려면 3장 이벤트 검색을 쓴다.

### 6.4 시간별 사전 집계 (Q2)

큰 `normalized_event`·`raw_log`를 위젯 요청마다 24~168시간(보고서는 월간까지) 범위로 훑으면 느리다. 그래서 **끝난 시간(정각~정각)**의 건수를 미리 세어 둔다.

#### 테이블

| 테이블 | 키 | 값 |
|---|---|---|
| `stat_event_hourly`(TB_23) | `bucket_hour`, `target_id`, `event_type_code`, `severity`(미부여 `NONE`) | `event_count` |
| `stat_raw_hourly` | `bucket_hour`, `target_id` | `raw_log_count` |
| `stat_hour_state` | `bucket_hour` | `aggregated_at`, `fail_count`, `last_error`, `next_try_at`, `dirty_seen_at` (시각별 집계 상태, 한 행) |

**기능정의서 TB_23과 다른 점**: 표 정의에는 `raw_log_count` 열이 이벤트 집계와 같은 표에 있다. 하지만 원본 로그 수는 이벤트 유형·위험 등급과 무관한 값이다. 같은 표에 두면 유형 칸에 가짜 값을 넣어야 하고, 이벤트 행마다 같은 값이 중복된다. 그래서 **`stat_raw_hourly`로 따로** 두었다(정의서 대비 변형, 지금 코드의 결정). 집계 상태(`stat_hour_state`)도 명세에 없는 보조 표다.

#### 시각별 상태 (`stat_hour_state`)

처음에는 "어디까지 집계했나"를 `parse_cursor`의 연속 범위(`dashboard_stat`, `dashboard_stat_from`)로 기록했다. 한 시각이 실패하면 뒤의 모든 시각이 막히고, 다시 집계할 시각을 하나만 골라낼 수 없었다. 그래서 **시각마다 한 행**으로 바꿨다. 11은 옛 커서 행 두 개를 지운다(집계 행에는 상태가 없으므로 그 시각은 원본에서 세다가 백필로 다시 집계된다).

| 칸 | 의미 |
|---|---|
| `aggregated_at` | 집계를 마친 시각. **NULL이면 아직이거나, 늦은 이벤트 때문에 다시 집계 대기** |
| `fail_count`, `last_error`, `next_try_at` | 실패 횟수, 마지막 오류(300자), 다음 시도 시각 |
| `dirty_seen_at` | 이 시각을 다시 집계하게 만든 늦은 이벤트 중 가장 늦은 `created_at` (같은 이벤트로 되풀이하지 않게) |

**조회는 `aggregated_at`이 있는 시각만 집계 테이블에서 읽고, 나머지 시각은 원본에서 센다.** 한 시각 단위로 정해지므로 두 번 세거나 빠뜨리지 않는다.

#### 누가 언제 집계하나

- **탐지기가** 매 회차(10초) **탐지가 끝난 뒤**에 `aggregate_safe`를 부른다(탐지가 항상 먼저). 웹은 집계하지 않는다.
- **집계 대상 시각**: 정각 + `dashboard.stat_lag_sec`(120초)이 지난 시각, 그리고 `dashboard.stat_backfill_hours`(**9,600시간 = 400일, 로그 보관 기간 전체**) 안에 있으면서 상태 행이 없거나(`aggregated_at`이 NULL이고 실패 한도 미만, 재시도 시각이 지남)인 시각. **가장 오래된 원본보다 앞 시각은 집계하지 않는다**(`dashboard.data_start()`: 정규화 이벤트와 원본 로그 중 가장 오래된 시각의 정시. 빈 상태 행을 만들지 않는다).
- **회차당 작업량 제한**: 최근 시각부터(**최신 시각 우선**) 최대 `dashboard.stat_hours_per_tick`(2)시각, 총 시간 예산 `dashboard.stat_tick_budget_ms`(3,000ms) 안에서만 한다. 남은 시각(백필)은 다음 회차에 이어서 한다. 한 회차가 탐지를 오래 막지 않게 한 것이다. **400일치를 처음 따라잡는 데 약 13시간**이 걸린다(9,600시각 ÷ 회차당 2시각 × 10초). 그동안 안 채워진 시각은 원본에서 센다. 로그에는 회차마다 `대시보드 시간별 집계 2시간 완료`가 남는다.
- **시각마다 커밋**하고, 한 시각은 **지우고 다시 넣어**(`DELETE` 뒤 `INSERT ... GROUP BY`) 여러 번 해도 같은 결과(멱등)다. 끝나면 상태 행에 `aggregated_at = now()`, 실패 칸 초기화.
- **실패 처리**: 한 시각이 실패하면(쿼리 시간 상한 `dashboard.stat_timeout_ms` 5,000ms 포함) 그 시각만 롤백하고 `fail_count`를 올려 **`dashboard.stat_retry_sec`(60) × 2^(실패 횟수 − 1)초** 뒤 다시 시도한다(60, 120, 240초). **`dashboard.stat_max_failures`(3)번**째 실패에는 `ERROR` 로그(`더 시도하지 않고 원본에서 센다`)를 남기고 더 시도하지 않는다. 그 시각은 계속 **원본에서 센다.** 다른 시각을 막지 않는다. `dashboard-rebuild`로 그 시각을 다시 집계할 수 있다.
- **탐지에 영향 없음**: 집계는 탐지와 다른 연결·트랜잭션이고 예외를 삼킨다(`대시보드 시간별 집계 실패(다음 회차에 다시)`).
- **잠금**: 집계기와 `rebuild`는 **세션 advisory lock**(`dashboard.stat_lock_key` 5200618, 탐지의 `detect.advisory_lock_key`와 다른 번호)을 공유한다. 시각마다 커밋하므로 트랜잭션 잠금이 아니라 세션 잠금이다. 탐지기가 잠금을 못 잡으면(다른 탐지기, 진행 중인 rebuild) 이번 회차를 건너뛴다.
- **11 적용 전**: `stat_hour_state`가 없으면 경고 없이 건너뛴다(탐지기를 먼저 올려도 안전).

#### 늦게 들어온 이벤트 (자동 감지)

집계가 끝난 과거 시각에 **나중에 저장된** 이벤트(옛 로그 업로드, 시계가 어긋난 송신, 늦은 파싱)는 그 시각의 저장된 숫자를 옛 값으로 만든다. 이전 설계는 이것을 수동 `dashboard-rebuild`로만 고쳤다. 지금은 **자동으로 감지해 다시 집계**한다.

- 기준은 `normalized_event.created_at`(저장 시각)이다. 새 인덱스 `ix_event_created`로 최근 저장분만 본다.
- **워터마크**: `parse_cursor`의 `dashboard_dirty`(마지막으로 본 시각). 매 회차 (워터마크 − `dashboard.stat_dirty_margin_sec`(600초)) 이후에 저장된 이벤트를 훑는다(여유는 커밋이 늦은 이벤트를 위한 겹침).
- 이벤트의 **`event_time`이 속한 시각이 이미 집계돼 있고**, 그 이벤트가 집계 시점 직전보다 나중에 저장됐다면 그 시각의 `aggregated_at`을 NULL로 되돌려 다시 집계 대기로 만든다(`dirty_seen_at`에 그 이벤트의 `created_at`을 적어 같은 이벤트로 되풀이하지 않는다).
- **`raw_log`는 보지 않는다.** 집계 기준 `received_at`이 곧 넣은 시각이라 "나중에 들어온 과거 행"이 생기지 않는다(`stat_lag_sec`가 커밋 지연을 덮는다).
- **놓치는 경우**: 마진 창(10분)보다 더 오래 전에 저장된 행, 즉 탐지기가 오래 꺼져 있던 사이에 저장된 늦은 이벤트다. 그것은 `dashboard-rebuild`로 고친다.

#### 조회가 집계와 실시간을 합치는 방법

- **집계가 있는 시각**(`aggregated_at`): `stat_event_hourly`·`stat_raw_hourly`에서 시각 목록(`bucket_hour = ANY(...)`)으로 읽는다.
- **나머지 시각**(현재 시각, 아직 안 된 시각, 실패한 시각, 백필 한도 밖): 연속된 시각을 구간 `[a, b)`로 묶어 **구간마다 단일 범위 조건**으로 원본을 센다. 구간이 여럿이면 `UNION ALL`로 합친다. 단일 범위라서 파티션 프루닝과 인덱스 범위 검색이 된다(`EXPLAIN`으로 확인).
- 5분 단위(기간 1h)는 집계(시간 단위)를 못 쓰므로 **전부 실시간**이다. 집계가 아직 없으면 전부 실시간이다(느리지만 틀리지 않다).

#### 다시 집계 (`dashboard-rebuild`)

```
(.venv) user@vm:~/바탕화면/capstone/backend$ flask --app run dashboard-rebuild --from 2026-11-01 --to 2026-11-30
다시 집계 완료: 720시간
```

- 날짜는 KST이고 종료일을 포함한다. 시작이 종료보다 늦거나 형식이 틀리면 오류로 끝난다.
- **범위는 최대 `dashboard.rebuild_max_days`(31)일**이다. 넘으면 `다시 집계 범위는 최대 31일입니다.`로 끝난다(한 번에 너무 오래 잠그지 않게).
- 집계기와 **같은 잠금을 기다린다.** 탐지기가 집계 중이면 끝날 때까지 기다린 뒤 한다. 각 시각은 같은 `_aggregate`(멱등)로 다시 만들고 상태 행을 `aggregated_at`으로 채운다. 한 시각이라도 실패하면 거기서 멈추고 오류를 낸다.

### 6.5 기간과 추이

기간은 `1h`, `24h`, `7d`(기본 `24h`)다. 모든 칸은 **현재 시각 칸을 포함**한다.

| 기간 | 추이 단위(`trend.unit`) | 칸 수 | 설명 |
|---|---|---|---|
| `1h` | `5m` | 12 | 현재 5분 칸에서 55분 전까지. 전부 실시간 |
| `24h` | `1h` | 24 | 현재 정각에서 23시간 전까지(정각 단위, 정확히 24시간이 아니라 시간 칸 24개) |
| `7d` | `1h` | 168 | 현재 정각에서 167시간 전까지. 추가로 `trend_daily`(일별) |

- `trend.points[]`는 `{t, count}`이고 `t`는 **KST ISO 시각**이다.
- **`trend_daily`**(`7d`만): 시간 칸을 **KST 날짜**별로 합친 `{t: "YYYY-MM-DDT00:00:00+09:00", count}`. 첫 날과 마지막 날은 일부 시간만 포함한다.
- 이벤트 총수(`events.total`)는 모든 칸의 합이다.

### 6.6 API 명세

모든 경로는 `/api/dashboard` 아래이고 로그인이 필요하다(전 역할 공통). 오류는 `{"error": 문장}`.

#### 6.6.1 GET /api/dashboard?period=1h|24h|7d

위젯 데이터를 **한 번에** 돌려준다. 쿼리 시간 상한은 3장과 같은 `LOGS_QUERY_TIMEOUT_MS`(`limit_time`)다.

- **오류**: 알 수 없는 `period`(문자열이 아닌 값 포함)는 400 `기간은 1h, 24h, 7d 중 하나입니다.`. **쿼리 시간 상한에 걸리면 503** `대시보드 조회 시간이 초과되었습니다. 잠시 후 다시 시도하세요.`. **동시 계산이 `dashboard.max_concurrent`(4, 프로세스당)를 넘으면 429** `대시보드 요청이 많습니다. 잠시 후 다시 시도하세요.`.
- **결과 캐시**: 같은 (기간, 원문 열람 가능 여부) 결과를 `dashboard.cache_sec`(10초) 동안 프로세스 안에서 공유한다. 여러 사용자가 30초마다 부르는 요청이 같은 계산을 되풀이하지 않는다. 캐시가 맞으면 동시 상한 계산에 들어가지 않는다. 가림 여부(`show`)가 키에 있으므로 VIEWER용 결과와 분석가용 결과가 섞이지 않는다.
- 최근 경보에는 **`rule_name`**이 모든 역할에 붙는다. VIEWER에게는 `title`이 `null`, `title_masked: true`다(6.7).
- 공격 IP TOP의 동점은 **IP(`inet`) 순서**로 정렬한다(문자열 순서가 아니다).

```json
{
  "period": "24h", "from": "...", "to": "...", "generated_at": "...", "refresh_sec": 30,
  "collect": { "total": 1884, "by_target": [{ "target_id": 1, "name": "local-auth", "count": 1500 }] },
  "events": { "total": 322, "by_severity": { "CRITICAL": 12, "HIGH": 0, "MEDIUM": 3, "LOW": 8, "INFO": 250 } },
  "trend": { "unit": "1h", "points": [{ "t": "2026-11-30T09:00:00+09:00", "count": 41 }] },
  "trend_daily": null,
  "attack_types": [{ "attack_type": "무차별 대입", "name": "무차별 대입", "count": 12 }],
  "top_ips": [{ "source_ip": "192.0.2.66", "count": 1 }],
  "recent_threats": [{ "threat_id": 7, "threat_no": "EVT-20261130-0007", "detected_at": "...", "rule_name": "SSH 반복 인증 실패",
                       "severity": "CRITICAL", "source_ip": "192.0.2.66", "user_account": null, "user_masked": true }],
  "recent_alerts": [{ "alert_id": 7, "alert_no": "ALT-0007", "created_at": "...", "severity": "CRITICAL", "title": "...", "title_masked": false,
                      "rule_name": "SSH 반복 인증 실패", "status": "NEW" }],
  "alerts": { "new_count": 3 }
}
```

- `refresh_sec`: 화면의 자동 새로 고침 주기. `dashboard.refresh_sec`(30)과 `dashboard.refresh_min_sec`(10) 중 **큰 값**이다(최소값 미만은 허용하지 않는다).
- 위 값들은 모양을 보이려는 예시이고 실제 값이 아니다.

#### 6.6.2 GET·PUT /api/dashboard/preferences

내 화면 설정이다(사용자별, 모든 역할이 **자기 것만** 읽고 바꾼다).

- GET 응답: `{"widgets": {키: true/false ...}, "period": "24h", "widget_keys": [...]}`. 저장된 행이 없으면 모든 위젯 표시, 기간 `24h`.
- PUT 본문(부분 수정, 둘 다 선택): `{"widgets": {"top_ips": false}, "period": "7d"}`. 준 위젯 키만 덮어쓰고 나머지는 유지한다. 응답은 저장 뒤의 설정.
- **위젯 키 허용 목록(8개)**: `collect`, `events`, `trend`, `severity_ratio`, `attack_types`, `top_ips`, `recent_threats`, `recent_alerts`.
- 검증(400): `widgets`·`period` 밖의 키, 허용 목록 밖의 위젯 키(`알 수 없는 위젯입니다: ...`), 불리언이 아닌 값, 알 수 없는 기간. 본문이 JSON 객체가 아니면 `입력값을 확인하세요.`. 로그인하지 않으면 401.
- 저장 형식은 `user_preference`(TB_22)의 `dashboard_period`(`1H`/`24H`/`7D`)와 `dashboard_widgets`(JSON)다. API는 소문자(`24h`)를 쓰고 서버가 바꾼다.

#### 6.6.3 CLI

`flask --app run dashboard-rebuild --from YYYY-MM-DD --to YYYY-MM-DD` (6.4).

### 6.7 권한과 마스킹

| 기능 | ADMIN | ANALYST | VIEWER |
|---|---|---|---|
| 대시보드 조회 | O | O | O (계정 가림) |
| 내 화면 설정 조회·변경 | O | O | O |
| 다시 집계(CLI) | 서버에서 직접 실행 | | |

- **VIEWER에게는 대시보드 어디에도 계정 값을 주지 않는다.** 최근 위협의 `user_account`는 값이 있으면 `null`, `user_masked: true`다. 4장의 공용 판정(`summary.account_masked`)은 로그인 실패 계열만 숨기지만, 대시보드는 **그보다 엄격**해서 성공한 로그인 계정도 숨긴다(요약 화면이라 위협별로 판정하지 않고 단순하게 모두 숨김).
- **최근 경보의 `title`도 VIEWER에게는 `null`**(`title_masked: true`)이고 대신 `rule_name`을 보여 준다. 5.8에서 "만들 때 계정을 넣지 않는다"고 했지만 **예전에 만들어진 경보 제목에는 계정이 들어 있을 수 있기** 때문이다(대시보드는 안전 쪽으로 가린다. 경보 목록 자체는 5장의 방식).
- 출발지 IP, 규칙 이름, 위협·경보 번호는 보인다.
- 화면 설정은 요청한 사용자 한 명의 행(`user_id`)만 읽고 쓴다. 남의 설정은 볼 수 없다.

### 6.8 화면 (`DashboardPage.jsx`)

- **상단**: 기간 전환(1시간·24시간·7일), 위젯 표시 설정 패널(위젯 8개 체크, 기본 기간 선택, 저장은 `PUT /dashboard/preferences`).
- **요약 지표 카드**: 수집 건수, 이벤트 총수, 미확인 경보(경보 관리 링크), 위험 등급 요약.
- **위젯**: 이벤트 추이(막대, 7일이면 시간별/일별 전환), 위험 등급 분포(가로 막대), 공격 유형 TOP 5, 주요 공격 IP TOP 5, 수집 대상별 로그 건수, 최근 위협 이벤트(행의 규칙 이름이 `#analysis?threat=<id>` 링크), 실시간 경보(`#alerts` 링크).
- **차트는 SVG와 CSS다**(Q5). 차트 라이브러리를 쓰지 않는다. 막대의 툴팁은 SVG `<title>`이고 화면 낭독기용 수치 표를 따로 둔다(차트는 `aria-hidden`).
- **자동 새로 고침**(Q3): 서버가 준 `refresh_sec`(기본 30초)마다 다시 불러온다. **탭이 숨겨져 있으면(`document.hidden`) 쉰다.** 다시 보이면 바로 한 번 부른다. 자동 호출은 `X-Background: 1` 헤더(`api(path, { background })`, 29단계)를 붙여 **세션 만료 시각을 밀지 않는다.** 자리를 비워도 자동 호출 때문에 세션이 영원히 유지되지 않는다.
- 처음에는 저장된 기본 기간을 받은 뒤에 대시보드를 부른다. 위젯 표시는 화면 설정을 따른다.

### 6.9 테이블과 기록 규칙

#### user_preference (TB_22)

| 컬럼 | 의미 |
|---|---|
| `user_id` | PK, `admin_user` 참조(사용자당 1행, 없으면 기본값) |
| `theme` | `LIGHT`/`DARK` (대시보드는 쓰지 않음) |
| `dashboard_period` | `1H`/`24H`/`7D` (CHECK) |
| `dashboard_widgets` | 위젯별 표시 여부 JSON. 키 허용 목록은 서버가 검증 |
| `list_columns` | 목록 표시 항목(영역 3 등에서 쓸 예정, 지금은 쓰지 않음) |
| `updated_at` | 수정 시각 |

- `INSERT ... ON CONFLICT (user_id) DO UPDATE`로 저장한다. `dashboard_widgets`는 기존 JSON에 받은 키를 **합친다**(`||`). 준 키만 바뀐다.

#### 그 밖

- `stat_event_hourly`, `stat_raw_hourly`는 집계 전용이다. 사람이 직접 고치지 않는다. 틀어졌으면 `dashboard-rebuild`로 다시 만든다.
- `stat_hour_state`: 시각별 집계 상태(6.4). 사람이 직접 고치지 않는다.
- `parse_cursor`의 `dashboard_dirty`(늦은 이벤트를 찾은 `created_at` 워터마크, epoch 초를 `last_id`에). 파서·탐지기의 커서와 같은 테이블을 이름만 달리해 쓴다. 옛 `dashboard_stat`·`dashboard_stat_from` 행은 11이 지운다.
- `ix_raw_log_received`(`raw_log (received_at)`): 집계 안 된 시각의 전체 수집 건수를 실시간으로 셀 때 쓴다. 기존 인덱스는 대상별이라 전체 범위에 못 쓴다.
- `ix_event_created`(`normalized_event (created_at)`): 늦게 저장된 이벤트를 `created_at` 범위로 찾을 때 쓴다(파티션 부모에 만들면 모든 파티션에 생긴다).

### 6.10 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 위젯별 원천** | "건수"의 뜻이 위젯마다 다르다. 이벤트 수는 `normalized_event`, 공격 IP·최근 위협은 사람이 볼 단위인 `threat_event`, 수집 건수는 원본 `raw_log`(삭제·내부 대상 제외), 경보는 `alert`. 미확인 경보 수는 기간과 무관하게 전부 센다(오래된 미확인을 놓치지 않으려고) |
| **Q2 시간별 사전 집계** | 매 요청마다 큰 테이블을 훑지 않으려는 것이다. 정각 단위로 끝난 시각만 집계하고(`stat_lag_sec`로 늦은 커밋 포함), 집계가 없는 시각은 실시간으로 세어 합친다. 시각 단위로 지우고 다시 넣어 멱등이다. `raw_log_count`는 유형·등급과 무관해 별도 표로 뺐다(정의서 TB_23 대비 변형) |
| **시각별 상태(`stat_hour_state`)** | 연속 범위 커서는 한 시각이 실패하면 뒤가 모두 막히고 시각 하나만 다시 하기 어려웠다. 시각마다 한 행으로 두면 실패를 그 시각에만 가두고(재시도·한도), 늦은 이벤트 시각만 골라 되돌릴 수 있다 |
| **회차당 작업 상한, 최신 시각 우선** | 백필이 탐지기 회차를 오래 잡으면 탐지가 늦어진다. 회차당 2시각·3초 예산으로 자르고 최근 시각부터 채워 화면에 가까운 쪽이 먼저 빨라진다. 탐지는 항상 집계보다 먼저다 |
| **실패 백오프와 한도** | 같은 시각이 계속 실패하면 DB를 두드리지 않도록 60초부터 2배씩 늘리고, 3번이면 포기하고 원본에서 센다(다른 시각은 계속) |
| **`created_at` 워터마크로 늦은 이벤트 감지** | 수동 `dashboard-rebuild`만 있으면 옛 로그 업로드 뒤 추이가 틀린 채로 있었다. 저장 시각을 기준으로 이미 집계된 시각을 되돌려 자동으로 고친다. `raw_log`는 집계 기준이 넣은 시각이라 따로 감지하지 않는다 |
| **세션 advisory lock 공유** | 집계기와 `rebuild`가 같은 시각을 동시에 지우고 넣으면 숫자가 틀어진다. 같은 키의 세션 잠금으로 직렬화한다(시각마다 커밋하므로 세션 잠금) |
| **결과 캐시, 동시 계산 상한** | 사용자 수만큼 같은 계산을 되풀이하지 않는다(10초). 한꺼번에 몰리면 상한을 넘는 요청은 429로 돌려 DB를 지킨다(프로세스당) |
| **탐지기가 집계** | 새 프로세스를 늘리지 않으려고 이미 도는 탐지기의 회차에 붙였다. 웹은 읽기만 하므로 웹이 느려지지 않고, 집계 실패가 탐지를 막지 않도록 연결·트랜잭션을 나눴다 |
| **Q3 30초 폴링, 숨김 탭은 쉼, 세션 비연장** | 실시간 연결(웹소켓) 없이 단순하게. 보이지 않는 탭은 서버를 괴롭히지 않는다. 자동 호출이 세션을 연장하면 자리를 비워도 세션이 안 끝나므로 `X-Background`로 연장하지 않는다 |
| **Q4 화면 설정 저장** | 사용자마다 보고 싶은 위젯이 다르다. 허용 목록(8개)으로만 받아 임의 키가 저장되지 않게 한다. 기간은 `1H`/`24H`/`7D`로 저장 |
| **Q5 SVG·CSS 차트** | 라이브러리 의존성과 번들 크기를 늘리지 않는다. 단순한 막대·비율이면 충분하다 |
| VIEWER에게 계정 없음 | 대시보드 한 화면에서 위협별로 판정하기보다 모두 숨기는 편이 단순하고 안전하다 |
| 쿼리 시간 상한 | 대시보드 한 번에 쿼리가 여러 개라 `limit_time`으로 전체 상한을 건다(넘으면 503). 집계 쿼리는 별도 `stat_timeout_ms` |

#### 보안·안정성 점검 대응 요약

| 항목 | 문제 | 대응 |
|---|---|---|
| 집계가 탐지를 막음 | 집계 쿼리가 느리거나 실패하면 탐지 회차가 영향을 받음, 한 시각의 연속 실패가 뒤를 막음 | `aggregate_safe`: 별도 연결·트랜잭션, 쿼리 시간 상한 5초, 예외를 삼킴, 회차당 2시각·3초, 시각별 실패·백오프·3번 포기 |
| 중복·누락 집계 | 두 탐지기·rebuild가 같은 시각을 동시에 집계, 같은 시각을 두 번 셈 | 세션 advisory lock 공유, 시각 단위 삭제 후 삽입(멱등), 시각 단위로 집계/실시간을 나눔 |
| 늦은 이벤트로 틀린 숫자 | 집계 뒤 저장된 과거 이벤트가 반영 안 됨 | `created_at` 워터마크로 감지해 그 시각만 다시 집계 |
| 요청 폭주 | 사용자 여럿이 대시보드를 동시에 요청해 DB 부하 | 10초 캐시, 동시 계산 4개 상한(429), 쿼리 취소는 503 |
| 옛 경보 제목의 계정 | VIEWER가 최근 경보 제목에서 계정을 봄 | 제목 `null`(`title_masked`), 규칙 이름 제공 |
| 잘못된 `period` | 문자열이 아닌 값이 500을 냄 | 문자열·허용 목록 검사로 400 |
| 계정 노출 | VIEWER가 대시보드의 최근 위협에서 계정을 봄 | 모든 계정 값을 `null`(`user_masked`) |
| 화면 설정 주입 | 임의 키·타입이 JSON에 저장됨 | 위젯 키 허용 목록, 값은 불리언만, 기간은 3가지만 |
| 세션 연장 | 30초 폴링이 세션을 영원히 유지 | `X-Background`로 만료 시각을 밀지 않음 |
| 무거운 조회 | 큰 기간 조회가 DB를 오래 점유 | `limit_time`(`LOGS_QUERY_TIMEOUT_MS`), 집계 사용 |

### 6.11 운영

- **DB 적용**: `./init_db.sh siren_db 11 99`. 11은 01, 02, 04, 06, 08(`parse_cursor`) 다음, 99 앞에서 실행한다. 여러 번 실행해도 안전하다. 새 테이블이 생겼으므로 **99(권한)를 다시 실행**한다. `--test` 포함 전체 목록은 `01 02 04 05 06 07 08 09 10 11 99`다.
- **탐지기를 새 코드로 재시작**한다. 재시작하면 집계가 시작된다. 회차당 최대 2시각씩 최근 시각부터 가장 오래된 원본(최대 400일 전)까지 채우므로(10초마다) **전부 채우는 데 시간이 걸리고(400일이면 약 13시간)**, 로그에 회차마다 `대시보드 시간별 집계 2시간 완료`가 남는다. 채워지기 전의 시각은 대시보드가 원본에서 실시간으로 센다(느리지만 틀리지는 않다).
- **상태 확인**: `SELECT bucket_hour, aggregated_at, fail_count, last_error, next_try_at FROM stat_hour_state ORDER BY bucket_hour DESC LIMIT 12;` 실패가 쌓인 시각은 `fail_count`가 3이고 `last_error`가 있다(로그에 `ERROR`).
- **웹을 재시작**하면 `/api/dashboard` 라우트와 CLI가 생긴다.
- 탐지기를 오래 꺼 두면 켠 뒤 백필 한도(400일) 안에서 회차마다 따라잡고, 그보다 오래된 시각은 집계 없이 원본에서 센다(6.4).
- **오래된 달을 빨리 채우려면** `dashboard-rebuild`(한 번에 31일)를 달마다 실행한다. 보고서(7장)가 집계 안 된 시각을 48시간 넘게 세야 하면 503이 나므로(7.5) 지난 달 보고서를 만들기 전에 필요할 수 있다.
- **옛 집계 정리**: 로그 보관 기간 정리(8장, 8.4)가 원본 파티션을 지울 때 `dashboard.purge_stats`가 `stat_event_hourly`·`stat_raw_hourly`·`stat_hour_state`의 `cutoff`가 속한 달 시작(UTC) 이전 행도 함께 지운다.
- 늦게 저장된 과거 이벤트는 자동으로 감지해 그 시각을 다시 집계한다. 탐지기가 오래 꺼져 있던 사이에 저장된 것(마진 창 밖)이나 실패로 포기한 시각은 `dashboard-rebuild`(최대 31일)로 고친다.
- 대시보드가 `429`면 동시 계산이 상한을 넘은 것이다. 잠시 뒤 다시 하거나 `dashboard.max_concurrent`를 조정한다. 전체 응답은 10초 캐시된다.

### 6.12 검증 결과 (개발 VM, 2026-11-30)

- 첫 구현의 `tests/test_dashboard.py`는 **11 passed**(전달받은 결과). 항목: 집계와 실시간 경계에서 합계가 같음, 집계의 멱등과 백필, 집계 실패가 탐지를 멈추지 않음, 기간 검증과 비로그인, 기간별 칸 수(1h 12칸·24h 24칸·7d 168칸), VIEWER에게 계정 없음, 내부 대상 제외, 시간 상한 적용, 화면 설정(허용 목록·부분 수정·사용자 격리).
- 첫 구현에서 탐지기 재시작 로그: `대시보드 시간별 집계 168시간 완료`(집계를 회차당 제한하기 전의 동작).
- **재작업 뒤**(시각별 상태, 회차 제한, 늦은 이벤트 감지, 캐시·동시 상한): 13:10에 탐지기를 재시작하자 회차마다 `대시보드 시간별 집계 2시간 완료`가 남았다.
- 전체 pytest 결과(`test_dashboard.py`, `test_dashboard2.py` 포함): **694 passed, 2 skipped** (2026-11-30, 실패 0). 대시보드 테스트 59개는 두 번 연속 실행해도 모두 통과했다(순서·시각 독립)
- 보안 점검은 진행 중이라 나오면 이 절을 보강한다.

---

## 7장 보고서 관리

기능정의서 2차 No 187–212(영역 7). 기간(일간·주간·월간)과 항목을 고르면 **PDF 또는 CSV 보고서를 그 자리에서 만들어 내려 준다.** 보고서의 숫자는 6장 대시보드와 **같은 방식**(시간별 집계 + 원본 실시간)으로 센다. 가장 큰 특징은 **서버에 보고서 파일을 남기지 않는다**는 점이다. 이력에는 만든 **조건**만 기록하고, 다시 내려받으면 저장된 조건으로 다시 만든다(7.4). 웹(Flask)만 쓰고 새 프로세스는 없다. 영역 8(No 213–238)과는 다른 장이다.

> 이 장은 `feature/report` 브랜치의 커밋하지 않은 변경 상태를 읽고 썼다. 코드와 이 문서가 다르면 코드를 기준으로 한다.
> 개발 VM에서 확인한 것(2026-11-30): 전체 pytest **791 passed, 2 skipped, 0 failed**(보고서·대시보드 테스트 156 passed). 백엔드를 임시 테이블로 돌려 월간 종합 PDF(74KB, 한글 글꼴 포함)와 주간 CSV(BOM 포함)가 만들어지는 것을 확인했다. 화면을 눌러 보는 시험은 따로 하지 않았다.

### 7.1 개요와 기능정의서 매핑

코드에는 No 표기가 없어 기능 단위로 묶어 적는다(No와의 정확한 대응은 추정).

| 기능정의서 No(187–212) | 기능 | 구현 위치 |
|---|---|---|
| 보고서 종류·기간·항목 선택 | 보안 현황 / 위협 분석 / 종합, 일간·주간·월간, 포함 항목 | `report.period`, `items_of`, `kind_of` |
| 미리 보기 | 기록 없이 내용만 계산해 화면에 표시 | `GET /api/reports/preview` |
| 파일 생성·다운로드 | PDF, CSV 만들기 | `POST /api/reports`, `to_pdf`, `to_csv` |
| 이력 | 생성한 보고서 조건 목록 | `GET /api/reports` |
| 다시 내려받기 | 저장된 조건으로 다시 생성 | `GET /api/reports/<id>/download` |

명세 외 추가·변형: 서버에 파일을 두지 않는 방식, `title` 열, 종합 보고서(`COMBINED`), 생성 실패 이력(`FAIL`), CSV 수식 주입 방지, 동시 생성 상한(생성·미리 보기 별도, 사용자당), 보고서 전체 시간 예산, 미리 보기 캐시, 글꼴 경로 제한, 집계가 따라잡는 중이면 503. **예약(자동) 생성은 없다**(명세에 없다).

결정 사항(사용자 승인, 7.10): PDF는 fpdf2와 한글 글꼴(Q1), 파일을 서버에 두지 않음(Q2), KST 달력 기간(Q3), 대시보드와 같은 집계 함수 공유(Q4).

### 7.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `services/report.py` | 기간 계산(`period`), 항목 검증(`items_of`), 내용 만들기(`build`, `_sections`), 표 행(`rows`), CSV(`to_csv`), PDF(`to_pdf`), 생성·이력·다시 내려받기(`generate`, `history`, `download`) |
| `routes/report.py` | `/api/reports`: 미리 보기, 생성, 이력, 다시 내려받기. 파일 응답 헤더, 시간 초과를 503으로 |
| `services/dashboard.py` | **공유 집계 함수로 분리**: `split`, `event_counts`, `target_counts`, `attack_counts`, `top_source_ips`, `threat_severity_counts`, `hourly_points`, `daily`. 6장 대시보드와 보고서가 같이 쓴다 |
| `services/common.py` | `ConcurrencyLimit`(동시 상한 도우미, 대시보드와 보고서 공용) 추가 |
| `database/12_report.sql` | `report`(TB_24), 인덱스 `ix_report_created`, 설정값 6개 (여러 번 실행해도 안전) |
| `database/init_db.sh` | `ALL`에 `12` 추가 |
| `requirements.txt` | `fpdf2>=2.8` 추가 |
| `run.py` | `report` Blueprint 등록 |
| `tests/test_report.py` | 영역 7 테스트(18개) |

#### 프론트 (`frontend/src/`)

| 파일 | 역할 |
|---|---|
| `pages/ReportsPage.jsx` | 보고서 화면: 조건 폼, 미리보기, 이력 표 |
| `api.js` | `download()` 추가: 파일 응답을 받아 저장한다. 오류는 `api()`와 같게 JSON 메시지로 던진다. 오류 처리 공통 함수 `fail()` 분리 |
| `App.jsx` | VIEWER에게는 보고서 메뉴를 숨긴다 |

### 7.3 보고서의 조건

#### 기간 (Q3)

**KST 달력 기준**이다. 날짜(`date`) 하나를 주면 그 날이 속한 기간이 된다.

| `period_type` | 기간 | 예 (`date`=2026-11-25 수요일) |
|---|---|---|
| `DAILY` | 그 날 하루 | 2026-11-25 |
| `WEEKLY` | 그 날이 속한 **월요일~일요일** | 2026-11-23 ~ 2026-11-29 |
| `MONTHLY` | 그 달 1일~말일 | 2026-11-01 ~ 2026-11-30 |

- `date`를 생략하면 **어제 / 지난주(오늘에서 7일 전이 속한 주) / 지난달**이다.
- **진행 중인 기간**(오늘이 포함된 기간)은 끝 시각을 **생성 시각**으로 자르고 `in_progress: true`로 표시한다. 화면은 `진행 중`, 파일 머리말은 `· 진행 중 (생성 시각까지)`를 붙인다.
- **미래 날짜는 400** `미래 날짜의 보고서는 만들 수 없습니다.`. 날짜 형식은 `YYYY-MM-DD`(아니면 400, 문자열이 아닌 값도 400), 알 수 없거나 문자열이 아닌 기간 단위는 400 `기간 단위는 DAILY, WEEKLY, MONTHLY 중 하나입니다.`.
- 계산 범위는 `[시작일 00:00 KST, 종료일 다음날 00:00 KST)` 반열림이다.

#### 항목과 종류

포함 항목은 **허용 목록 5개**다. 순서는 보고서 안에서의 순서이고 보낸 순서와 무관하다.

| 항목 키 | 분류 | 제목 | 내용 |
|---|---|---|---|
| `EVENT_STATS` | 보안 현황 | 이벤트 통계 | 이벤트 총수, 위험 등급별 건수, 추이(일간=시간별, 주간·월간=날짜별) |
| `TARGET_LOG_STATS` | 보안 현황 | 수집 대상별 로그 수 | 대상별 수집 건수(삭제·내부 대상 제외) |
| `SEVERITY_THREATS` | 위협 분석 | 위험 등급별 위협 | 등급별 위협 이벤트 수 |
| `ATTACK_TYPES` | 위협 분석 | 공격 유형 | 공격 유형별 이벤트 수 |
| `TOP_IPS` | 위협 분석 | 공격 IP 상위 | 위협을 많이 만든 출발지 IP 상위 `report.top_limit`(10) |

- **종류(`report_kind`)는 항목에서 정해진다**: 보안 현황 항목만 → `SECURITY_STATUS`(보안 현황 보고서), 위협 분석 항목만 → `THREAT_ANALYSIS`(위협 분석 보고서), **두 분류를 섞으면 `COMBINED`(종합 보고서)**.
- 항목이 없거나 목록이 아니거나 허용 목록 밖이면 400(`포함할 항목을 하나 이상 선택하세요.`, `알 수 없는 항목입니다: ...`).
- 제목은 `보안 현황 보고서 (주간 2026-11-23 ~ 2026-11-29)`처럼 만든다(하루면 날짜 하나).

### 7.4 서버에 파일을 두지 않는다 (Q2)

"보고서는 다운받은 쪽에서만 저장한다"는 사용자 아이디어를 그대로 구현했다.

- **요청 때 만들어 바로 내려 준다.** 서버 디스크에 PDF·CSV를 저장하지 않는다. 그래서 파일 저장소, 보관 기간, 삭제 정책, 디스크 용량 문제가 없다.
- **이력(`report`, TB_24)에는 조건만** 남긴다: 종류, 제목, 기간 단위, 시작·종료일, 항목 목록, 파일 형식, 상태, 만든 사람과 시각.
- **다시 내려받기**(`GET /reports/<id>/download`)는 **저장된 조건으로 다시 계산해** 새로 만든다. 그래서:
  - 내용 머리말에 `비고: 다시 생성한 보고서 (원 생성 ..., 재생성 ...)`가 붙는다(화면과 이력에서는 "다시 생성한 보고서"로 이해한다).
  - **숫자가 처음과 다를 수 있다.** 그 사이 데이터가 바뀌었을 수 있다(늦게 들어온 로그, 진행 중이던 기간이 끝남 등). 이력은 "그때 무엇을 냈나"의 증거가 아니라 "어떤 조건으로 만들었나"의 기록이다.
- **TB_24(`report`)와 다른 점**(기능정의서 대비 변형):
  - `file_path`, `file_size`: 컬럼은 두지만 **항상 NULL**이다(파일을 두지 않으므로).
  - `title`: 목록 표시용으로 **추가**했다.
  - `report_kind`: `COMBINED`(종합 보고서)를 **추가**했다.
  - `status`: 생성이 동기(요청 안에서 끝남)라 `DONE`/`FAIL`만 쓴다. 명세의 `RUNNING`은 CHECK에만 남겨 둔다.
- **감사 기록**(`admin_audit_log`, 메뉴 `보고서 관리`): 생성은 `CREATE`(조건), 다시 내려받기는 `DOWNLOAD`(형식)로 남는다. 실패한 생성도 `CREATE`(오류 사유 포함)로, **실패한 다시 내려받기도 `DOWNLOAD`(요약에 `실패`, 오류 사유 포함)**로 남는다. 동시 상한 초과(429)는 시도로 치지 않아 남기지 않는다.
- **열람 범위**: ANALYST 이상이면 **다른 사람이 만든 보고서도 이력에서 보고 다시 내려받을 수 있다.** 보고서에는 집계 숫자만 들어 있고, 내려받은 사람이 감사 기록에 남으므로 의도한 설계다(개인별 분리는 하지 않는다).

### 7.5 숫자와 파일

#### 대시보드와 같은 숫자 (Q4)

보고서의 숫자는 6장과 **같은 집계 함수**로 센다. 6장의 `services/dashboard.py`를 이를 위해 공유 함수로 쪼갰다. 같은 시각 범위에서는 **대시보드와 보고서의 숫자가 같다**(테스트 `test_numbers_equal_dashboard_functions`가 확인한다).

| 항목 | 공유 함수 |
|---|---|
| 이벤트 통계(총수, 등급, 추이) | `split`, `event_counts`, `hourly_points`, `daily` |
| 수집 대상별 로그 수 | `target_counts`(삭제·내부 대상 제외, 최대 `report.max_rows`) |
| 위험 등급별 위협 | `threat_severity_counts` |
| 공격 유형 | `attack_counts`(`attack_type`이 NULL이면 제외, 최대 `report.max_rows`) |
| 공격 IP 상위 | `top_source_ips`(이벤트가 아니라 위협 수) |

집계가 끝난 시각은 시간별 집계 표(6.4)를, 나머지는 원본을 실시간으로 센다. 시각 칸은 **KST 정각 단위**다(KST는 UTC+9라 시간 경계가 같다).

#### 시간 예산과 "집계가 따라잡는 중" 보호

- **전체 시간 예산**: `report.timeout_ms`(30,000ms)는 쿼리 하나가 아니라 **보고서 한 건 전체**의 예산이다. 시작할 때 마감 시각을 정하고 **쿼리를 하기 전마다 남은 시간**을 `statement_timeout`으로 건다. 남은 시간이 없으면 503 `보고서 생성 시간이 초과되었습니다. 기간이나 항목을 줄여 다시 시도하세요.`. 쿼리 하나하나가 30초씩 쓰는 일이 없다. 미리 보기·생성·다시 내려받기가 모두 같다.
- **집계가 따라잡는 중이면 503**: 보고서 기간 중 **집계가 없어 원본에서 세야 할 시간**이 `report.max_live_hours`(48)보다 많으면 원본을 훑지 않고 503 `시간별 집계가 아직 따라잡는 중입니다 (집계 안 된 N시간). 잠시 후 다시 시도하거나 관리자에게 다시 집계(dashboard-rebuild)를 요청하세요.`를 돌려준다. 가장 오래된 원본(`dashboard.data_start()`)보다 앞 시각은 원본이 없어 세지 않는다. 월간 보고서를 집계가 비어 있을 때 만들어 DB를 오래 붙잡는 것을 막는 것이다. 미리 보기·생성·다시 내려받기에 똑같이 적용된다.

#### 표 형태 (CSV와 PDF 공통)

모든 항목을 `(항목, 구분, 값)` 행으로 펼친다(`rows()`).

| 항목 | 구분 예 | 값 |
|---|---|---|
| 이벤트 통계 | `전체` / `등급 심각(CRITICAL)` / `추이 09:00` 또는 `추이 2026-11-25` | 건수 |
| 수집 대상별 로그 수 | 대상 이름 | 건수 |
| 위험 등급별 위협 | `심각(CRITICAL)` | 위협 수 |
| 공격 유형 | 공격 유형 이름 | 이벤트 수 |
| 공격 IP 상위 | 출발지 IP | 위협 수 |

#### CSV (`to_csv`)

- 표준 라이브러리 `csv`로 만든다. 맨 앞에 **BOM**(`EF BB BF`)을 붙여 엑셀이 UTF-8로 열게 한다(한글이 깨지지 않는다).
- 구성: 머리 정보(`보고서`, `기간`, `생성 시각`, 다시 생성이면 `비고`) → 빈 줄 → `항목,구분,값` 표.
- **수식 주입 방지**: 문자열 칸이 `=`, `+`, `-`, `@`, 탭, CR, **줄바꿈(LF)**, **전각 `＝` `＋` `－` `＠`**으로 시작하면(**앞 공백을 뺀 뒤에도 같다**, `lstrip()`) 앞에 `'`를 붙인다. 대상 이름이나 공격 유형 같은 문자열이 엑셀에서 수식으로 실행되는 것을 막는다(CSV injection). 숫자 칸은 그대로다.

#### PDF (`to_pdf`)

- **fpdf2**로 A4 PDF를 만든다. 한글 글꼴은 설정 `report.font_path`(기본 Noto Sans CJK의 TTC 파일 `/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc`)와 `report.font_index`(TTC 안의 면 번호, Noto Sans CJK는 `1` = 한국어)로 지정한다(Q1). PDF에는 사용한 글자의 글꼴이 **내장**된다.
- 구성: 제목(16pt), 기간·생성 시각 머리, 항목마다 소제목 + 표(구분 / 값 / 막대). 막대는 항목 안의 최댓값 대비 비율의 사각형이다(차트 라이브러리를 쓰지 않는다). 쪽 아래에 `현재쪽 / 전체쪽`. 구분 이름은 60자까지만 표시한다.
- **글꼴 경로 제한**: 설정 `report.font_path`는 설정 계열이라 바뀔 수 있다고 보고 서버가 임의 파일을 읽지 않게 막는다(8장의 설정 화면에서는 읽기 전용). 경로를 `realpath`(심볼릭 링크를 푼 실제 경로)로 바꾼 뒤 ① `.env`의 **`REPORT_FONT_DIRS`**(기본 `/usr/share/fonts:/usr/local/share/fonts`, 콜론으로 구분) 디렉터리 **아래**에 있고, ② 확장자가 **`.ttf`·`.otf`·`.ttc`**이며, ③ 파일이 있고, ④ `report.font_max_bytes`(52,428,800 = 50MB) 이하여야 한다.
- **글꼴에 문제가 있으면** 500 `보고서 글꼴 설정을 확인하세요 (시스템 설정 report.font_path).`이고 실패 이력이 남는다. **응답에는 경로를 넣지 않는다**(내부 경로 노출 방지). 자세한 이유(`허용 디렉터리 밖`, `확장자`, `파일 없음`, `크기 초과`)와 경로는 **서버 로그에만** 남는다.

#### 파일 이름과 응답 헤더

- 이름: `siren_report_<종류 소문자>_<시작일>_<종료일>.<pdf|csv>` (예: `siren_report_combined_2026-11-01_2026-11-30.pdf`).
- `Content-Disposition: attachment; filename="..."; filename*=UTF-8''...`, `Cache-Control: no-store`. 프론트의 `download()`가 `filename*`을 우선 읽어 저장한다.

### 7.6 API 명세

모든 경로는 `/api/reports` 아래이다. **모든 기능이 ANALYST 이상(ADMIN 포함)이고 VIEWER는 403**이다. 미리 보기와 이력 조회도 마찬가지다(`require_writable`). 오류는 `{"error": 문장}`.

| 메서드·경로 | 설명 |
|---|---|
| GET `/reports/preview?period_type=&date=&items=A,B` | 미리 보기. 이력·감사 기록 없음. 같은 조건의 결과는 `report.preview_cache_sec`(10초) 캐시. 응답은 아래 |
| POST `/reports` | 생성·다운로드. 본문 `{"period_type", "date", "items": [...], "format": "PDF"\|"CSV"}`. 응답은 **파일**(PDF/CSV). 이력(`DONE`)과 감사 기록 |
| GET `/reports?page=&size=` | 이력(최신순). `{content, total, page, size}`. `page × size ≤ 1,000,000`, `size` 최대 200 |
| GET `/reports/<id>/download` | 저장된 조건으로 다시 만들어 내려받기. 없으면 404. 감사 `DOWNLOAD` |

미리 보기 응답(`items` 키만 뺀다):

```json
{
  "kind": "COMBINED", "title": "종합 보고서 (주간 2026-11-23 ~ 2026-11-29)", "period_type": "WEEKLY",
  "start_date": "2026-11-23", "end_date": "2026-11-29", "in_progress": false, "generated_at": "...",
  "sections": {
    "EVENT_STATS": { "total": 322, "by_severity": { "CRITICAL": 12, "HIGH": 0, "MEDIUM": 3, "LOW": 8, "INFO": 250 },
                     "unit": "1d", "series": [{ "t": "2026-11-23", "count": 41 }] },
    "TARGET_LOG_STATS": [{ "target_id": 1, "name": "local-auth", "count": 1500 }],
    "SEVERITY_THREATS": { "CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0 },
    "ATTACK_TYPES": [{ "attack_type": "무차별 대입", "name": "무차별 대입", "count": 12 }],
    "TOP_IPS": [{ "source_ip": "192.0.2.66", "count": 1 }]
  }
}
```

값은 모양을 보이려는 예시다. `EVENT_STATS.series`는 일간이면 `{t: "2026-11-25T09:00:00+09:00"}`(시간별), 주간·월간이면 `{t: "2026-11-25"}`(날짜별)다.

이력 항목: `report_id`, `title`, `kind`, `period_type`, `start_date`, `end_date`, `items`, `file_format`, `status`(`DONE`/`FAIL`), `created_by`(로그인 ID), `created_at`.

#### 7.6.1 상태코드 요약

| 코드 | 경우 |
|---|---|
| 400 | 기간 단위·항목·형식(`파일 형식은 PDF 또는 CSV 입니다.`)·날짜 오류(**문자열이 아닌 값 포함**), 미래 날짜, 본문이 JSON 객체가 아님 |
| 401 | 로그인 안 함 |
| 403 | VIEWER |
| 404 | 없는 보고서 이력 |
| 429 | 동시 실행 상한 초과 `보고서 요청이 많습니다. 잠시 후 다시 시도하세요.`. 상한은 두 묶음이다. **생성·다시 내려받기**는 `report.max_concurrent`(2), **미리 보기**는 `report.preview_max_concurrent`(2)(프로세스당, 서로 막지 않는다). 그리고 **사용자당 각 1건**(같은 사용자가 같은 종류를 동시에 둘 못 한다). 시도로 치지 않아 이력·감사에 안 남음 |
| 500 | 한글 글꼴 설정 문제(`보고서 글꼴 설정을 확인하세요 (시스템 설정 report.font_path).`) 등 서버 오류(실패 이력이 남음) |
| 503 | 보고서 전체 시간 예산(`report.timeout_ms`, 30초) 소진 `보고서 생성 시간이 초과되었습니다. 기간이나 항목을 줄여 다시 시도하세요.`, 또는 **집계가 따라잡는 중**(집계 안 된 시간이 `report.max_live_hours` 48 초과, 7.5) |

### 7.7 화면 (`ReportsPage.jsx`)

- **VIEWER에게는 메뉴가 안 보이고**, 직접 주소로 열면 "보고서는 분석가 이상만 사용할 수 있습니다" 안내만 보인다. API는 모두 403이다(화면 숨김은 편의, 서버가 최종 검사).
- **왼쪽 폼**: 기간 단위(일간·주간·월간), 기준 날짜(기본: 지난주 등), 포함 항목(보안 현황 / 위협 분석 두 묶음의 체크박스, 기본 전부 선택), 생성 버튼(PDF / CSV). 항목을 하나도 고르지 않으면 안내가 나온다.
- **오른쪽 미리보기**: 조건이 바뀌면 잠시 뒤 `GET /reports/preview`로 보고서 내용을 표와 막대로 보여 준다(늦게 온 응답은 버린다). 진행 중 기간이면 `진행 중`이 붙는다.
- **아래 이력 표**: 만든 보고서의 제목·형식·상태·만든 사람·시각과 **다운로드** 버튼(다시 생성한 보고서). 실패(`FAIL`) 이력은 `생성 실패` 표시만 있고 다운로드 버튼이 없다.
- 파일은 `download()`가 `fetch`로 받아 임시 주소로 저장한다. 서버가 오류를 JSON으로 돌려주면 화면에 메시지로 보인다.

### 7.8 권한

| 기능 | ADMIN | ANALYST | VIEWER |
|---|---|---|---|
| 보고서 미리 보기·생성·이력·다시 내려받기 | O | O | X (403, 메뉴 숨김) |

- 보고서에는 대상별 로그 수, 공격 IP, 위협 건수가 들어간다. 분석가 이상만 만들고 본다. 이력에는 **누가 어떤 조건으로 만들었는지**가 남고, 만들거나 다시 내려받는 모든 시도가 `admin_audit_log`에 기록된다.

### 7.9 테이블과 기록 규칙

#### report (TB_24)

| 컬럼 | 의미 |
|---|---|
| `report_id` | PK |
| `report_kind` | `SECURITY_STATUS`/`THREAT_ANALYSIS`/`COMBINED` |
| `title` | 제목(200자, 명세 외 추가) |
| `period_type` | `DAILY`/`WEEKLY`/`MONTHLY` |
| `start_date`, `end_date` | KST 날짜(종료 ≥ 시작, CHECK) |
| `items` | 포함 항목 키 배열(JSON, 서버 허용 목록) |
| `file_format` | `PDF`/`CSV` |
| `file_path`, `file_size` | 사용 안 함, 항상 NULL |
| `status` | `DONE`/`FAIL` (`RUNNING`은 CHECK에만) |
| `created_by`, `created_at` | 만든 사용자(FK), 시각 |

- 이력은 지우지 않는다. 인덱스 `ix_report_created`로 최신순 목록을 빠르게 한다.
- 실패한 생성은 `FAIL`로 따로 커밋한다(실패한 트랜잭션을 정리한 뒤 이력과 감사만 남긴다). 동시 상한 초과(429)는 생성 시도로 치지 않아 남기지 않는다.

### 7.10 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 PDF는 fpdf2, 한글은 시스템 글꼴 설정** | 순수 파이썬이라 설치가 쉽다. 한글 글꼴 파일은 저장소에 넣지 않고 환경의 Noto CJK TTC를 `report.font_path`·`report.font_index`로 가리킨다(환경마다 다를 수 있어서 설정). 이 설정은 화면으로 바뀔 수 있는 설정 계열이므로 경로를 `.env`의 허용 디렉터리·확장자·크기로 제한하고 오류에 경로를 싣지 않는다(8장은 `report.font_path`·`report.font_index`를 읽기 전용으로 둔다). CSV는 표준 `csv`와 BOM이면 충분하다 |
| **Q2 파일을 서버에 두지 않음** | 사용자 아이디어("보고서는 다운받은 쪽에서만 저장"). 보고서에는 IP·건수가 들어 있어 서버에 쌓아 두면 보관·권한·삭제 문제가 생긴다. 조건만 기록하고 필요할 때 다시 만든다. 대가는 다시 생성한 보고서의 숫자가 달라질 수 있다는 것이고 머리말에 명시한다 |
| **Q3 KST 달력 기간** | 사람이 읽는 보고서는 "11월 3주차 월~일"이 자연스럽다. 롤링 7일이 아니라 달력 단위. 진행 중인 기간은 표시하고 미래는 막는다 |
| **Q4 대시보드와 같은 집계 함수** | 같은 기간의 숫자가 화면마다 다르면 신뢰가 깨진다. 집계 로직을 한 곳에 모아 공유한다 |
| 종합 보고서(`COMBINED`) | 보안 현황과 위협 분석 항목을 함께 고르는 경우를 종류 하나로 표현 |
| 기본값 | CSV 수식 이스케이프, 동시 생성 2·미리 보기 2·사용자당 1(429), 보고서 전체 30초 예산(503), 집계 안 된 시간 48시간 초과면 503, 미리 보기 캐시 10초, 목록형 항목 최대 1,000행, 공격 IP 상위 10 |
| **Q5 (사용자 결정) 집계를 보관 기간 전체로** | 월간 보고서는 한 달치, 지난 달 보고서는 400일 전까지 필요할 수 있다. 집계를 7일만 두면 오래된 달은 매번 원본을 훑게 된다. 그래서 시간별 집계를 로그 보관 기간 전체(400일)로 늘렸다(6.4). 대가는 처음 따라잡는 데 약 13시간이 걸리는 것이고 그동안 "집계가 따라잡는 중" 503이 날 수 있다 |
| **미리 보기·생성 상한 분리, 사용자당 1건** | 미리 보기(조건을 바꿀 때마다 호출)가 실제 생성을 막지 않게 하고, 한 사람이 요청을 쌓아 서버를 점유하지 못하게 한다. 같은 조건의 미리 보기는 짧게 캐시한다 |
| **보고서 전체 시간 예산** | 쿼리마다 30초를 주면 쿼리가 여러 개일 때 몇 분이 걸린다. 마감 시각을 정하고 쿼리마다 남은 시간을 건다 |
| **ANALYST 이상은 남의 보고서 이력도 본다** | 보고서에는 집계 숫자만 들어 있고, 다시 내려받는 사람이 감사 기록에 남는다. 팀의 분석가끼리 공유하는 것이 자연스럽다(의도한 설계) |
| 예약 생성 없음 | 기능정의서에 없다. 서버에 파일을 두지 않는 결정과도 맞지 않는다 |
| 동기 생성 | 보고서가 작아(수백 행) 요청 안에서 끝낸다. 상태는 `DONE`/`FAIL`뿐 |

#### 보안·안정성 대응 요약

| 항목 | 문제 | 대응 |
|---|---|---|
| 권한 | VIEWER가 대상·IP·건수를 봄 | 모든 API `require_writable`(403), 메뉴 숨김 |
| CSV 수식 주입 | 대상 이름 등이 엑셀에서 수식으로 실행. 앞 공백·줄바꿈·전각 문자로 우회 | `=+-@`·탭·CR·LF·전각 `＝＋－＠`으로 시작하면(앞 공백을 뺀 뒤에도) 앞에 `'` |
| 폭주·장시간 | 동시 생성이나 아주 큰 월간 보고서가 DB를 점유 | 생성 2·미리 보기 2·사용자당 1(429), 보고서 전체 30초 예산(503), 집계 안 된 시간 48시간 초과면 503, 미리 보기 캐시, 목록형 항목 최대 행 수 |
| 글꼴 경로 | 설정으로 임의 파일을 읽게 하거나 오류로 내부 경로가 노출 | `realpath` + `REPORT_FONT_DIRS` 아래 + `.ttf`/`.otf`/`.ttc` + 크기 상한, 응답에 경로 없음(서버 로그에만) |
| 서버 저장 위험 | 보고서 파일이 서버에 남아 유출·정리 문제 | 파일을 두지 않음 |
| 입력 | 임의 항목·형식·기간 | 항목 허용 목록, 형식 2가지, 기간 단위 3가지, 날짜 검증, 미래 금지 |
| 감사 | 누가 보고서를 만들었는지 | 생성(`CREATE`, 실패 포함)과 다시 내려받기(`DOWNLOAD`, **실패 포함**)를 `admin_audit_log`에 기록 |
| 입력 형식 | 문자열이 아닌 `period_type`·`format`·`date`가 서버 오류를 냄 | 문자열 검사로 400 |
| 헤더 | 파일 이름·캐시 | ASCII `filename` + `filename*`, `Cache-Control: no-store` |

### 7.11 운영

- **DB 적용**: `./init_db.sh siren_db 12 99`. 12는 01, 06 다음, 99 앞에서 실행한다. 여러 번 실행해도 안전하다. 새 테이블이므로 **99(권한)를 다시 실행**한다. `--test` 포함 전체 목록은 `01 02 04 05 06 07 08 09 10 11 12 99`다.
- **의존성**: `pip install -r requirements.txt`로 `fpdf2`를 설치한다(없으면 PDF 생성에서 `ModuleNotFoundError`).
- **한글 글꼴**: PDF를 만들 서버에 한글 글꼴 파일이 있어야 한다. 기본값은 `/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc`(Noto CJK, Ubuntu의 `fonts-noto-cjk` 패키지 기준). 다른 경로나 파일이면 설정 `report.font_path`(와 TTC라면 `report.font_index`)를 바꾸되, 그 파일이 **`.env`의 `REPORT_FONT_DIRS`(기본 `/usr/share/fonts:/usr/local/share/fonts`) 아래**에 있고 확장자가 `.ttf`·`.otf`·`.ttc`이며 50MB(`report.font_max_bytes`) 이하여야 한다. 글꼴에 문제가 있으면 500과 실패 이력이 남고 **이유와 경로는 서버 로그에만** 나온다(`journal`이나 웹 로그에서 `보고서 글꼴 사용 불가`를 찾는다).
- **집계가 비어 있을 때**: 새로 설치했거나 탐지기를 오래 꺼 두었다면 월간·지난 달 보고서가 503 `시간별 집계가 아직 따라잡는 중입니다`일 수 있다. 탐지기를 켜 두면 400일치를 따라잡는 데 약 13시간이 걸린다. 급하면 `dashboard-rebuild`(31일씩)로 해당 달을 먼저 채운다(6.11).
- 웹을 재시작하면 라우트가 생긴다. 탐지기·파서·수집기는 바꿀 필요가 없다.
- 파일 저장소가 없으므로 별도 정리 작업이 없다. 이력은 `report` 표에 쌓인다(8장의 보관 기간 정리 대상이 아니다).

### 7.12 검증 결과 (개발 VM, 2026-11-30)

- `tests/test_report.py` 18개(첫 구현)와 보안 보강 테스트를 포함해 보고서·대시보드 테스트는 156 passed(전달받은 결과). `tests/test_report.py`의 기본 항목: 기간 경계(주의 연도·월 경계, 윤년 2월, 월 말일), 기본 기간·진행 중·미래 거부, 항목 허용 목록과 종류 결정, VIEWER 403, **대시보드 함수와 숫자 일치**, CSV BOM·행·수식 이스케이프, PDF 매직 문자와 한글 글꼴, 글꼴 없음 오류, 동시 상한 429, 시간 상한 503, 생성·이력·감사·다시 생성, 실패 이력.
- 임시 테이블로 백엔드를 돌려 **월간 종합 PDF 74KB**(한글 글꼴 내장)와 **주간 CSV(BOM 포함)**가 만들어지는 것을 확인했다.
- 12 적용 전 전체 pytest는 710 passed, 4 skipped였다. **12 적용과 보안 보강 뒤 전체 결과: 791 passed, 2 skipped, 0 failed**(2026-11-30). 보고서·대시보드 테스트는 156 passed.
- 보안 보강(전체 시간 예산, 집계 따라잡는 중 503, 상한 분리와 사용자당 제한, 미리 보기 캐시, 글꼴 경로 제한, CSV 이스케이프 확대, 실패 다운로드 감사, 입력 형식 검사)이 모두 반영된 코드 기준이다.

---

## 8장 시스템 설정

기능정의서 2차 No 213–238(영역 8). 관리자가 **화면에서 설정값을 바꾸고**, 로그 **보관 기간**을 정해 오래된 로그가 자동으로 정리되게 하며, **경보 발생 정책**과 **화면 설정(테마·목록 칼럼)**을 다루고, **시스템 상태·버전·저장 공간**과 **관리자 작업 이력·로그인 이력**을 본다. 앞의 장들이 "설정값은 `system_setting`에 둔다"고 미뤄 온 것을 여기서 화면과 검증으로 마무리한다. 계정 관리 화면은 없고 계정은 CLI(1.9)로 만든다. 이 장으로 영역 1~8이 모두 구현되었다(설치·배포는 9장).

> 이 장은 `feature/settings` 브랜치의 커밋하지 않은 변경 상태를 읽고 썼다. 코드와 이 문서가 다르면 코드를 기준으로 한다.
> 개발 VM에서 확인한 것(2026-11-30): 13을 적용했고 설정 88개 키 모두에 검증 메타데이터가 들어 있다. 탐지기를 재시작하자 보관 기간 정리가 한 번 돌아 로그에 `파티션 0개 삭제`가 남았다. `purge --dry-run`이 동작한다. 전체 pytest: **1009 passed·4 skipped (실패 1건은 시험 가정 수정 후 재실행 통과, xfail 1건은 이후 수정)**. 화면을 눌러 보는 시험은 따로 하지 않았다.

### 8.1 개요와 기능정의서 매핑

코드에 No가 적힌 구간(222–238)만 표기하고 나머지는 기능 단위로 묶었다(213–221은 추정).

| 기능정의서 No | 기능 | 구현 위치 |
|---|---|---|
| 213–221(추정) | 설정값 조회·변경, 화면 설정(테마·목록 칼럼), 고급 설정 | `GET/PUT /api/settings*`, `services/sysconfig.py` |
| 222–224 | 로그 보관 기간 설정과 자동 정리 | `log.retention_days`, `log.purge_time`, `services/retention.py`, CLI `purge` |
| 225–228 | 경보 정책(등급별 발생 조건) | `GET/PUT /api/settings/alert-policy` |
| 229–233 | 시스템 상태·버전·저장 공간 | `GET /api/system/status`, `/api/system/storage`, `backend/VERSION` |
| 234–238 | 관리자 작업 이력(설정 변경 이력 포함)·로그인 이력 | `GET /api/system/audit-log`, `/api/system/login-history` |

결정 사항(사용자 승인, 8.12): 전용 양식 + 고급 표(Q1 c), 하루 한 번 정리와 파티션 DROP(Q2), 경보 정책은 설정 화면에서(Q3 a), 테마·목록 칼럼은 사용자별(Q4), 상태·버전은 전 역할이고 저장 공간·이력은 ADMIN(Q5), **보관 기간 단축은 유예 뒤 적용하고 늘리기는 바로(Q6 a, 8.4.2)**.

### 8.2 구성 파일

#### 백엔드 (`backend/`)

| 파일 | 역할 |
|---|---|
| `services/sysconfig.py` | 설정값 목록·검증·변경, **쌍 검사**, **보관 기간 단축 예약**(`_schedule_decrease`, `cancel_pending`, `apply_due_changes`), 경보 정책, 임계값 요약, 화면 설정(테마·칼럼), 상태·버전, 저장 공간, 작업 이력·로그인 이력(비밀 가림) |
| `services/retention.py` | 보관 기간 정리(`run`: 대상마다 한 트랜잭션), 실행 판단(`_due`: 완료 표시·시도 횟수), 탐지기용 스레드(`start_due`, `run_due`), 예약 단축 적용 호출 |
| `routes/settings.py` | `/api/settings`(설정값·단축 예약 취소·경보 정책·내 화면 설정), `/api/system`(상태·저장·이력), CLI `purge`. 키는 `^[a-z0-9_.]{1,100}$`가 아니면 404 |
| `parser/selfwatch.py` | 감사 `RETENTION_REDUCE`를 자체 이벤트 `siren_retention_reduce`로 만든다(8.4.2) |
| `services/common.py` | `audit(..., actor_id=)` 추가: 요청 밖에서 사람 대신 기록(예약 적용 = 예약한 관리자) |
| `database/13_settings.sql` | `system_setting` 검증 메타데이터 열·시드(88개 키), 새 설정 12개, 범위 밖·실수 값 보정, `setting_pending_change`(단축 예약), 이벤트 유형 `siren_retention_reduce`와 시드 탐지 규칙, `user_preference` 테마 제약, 정리 함수 `purge_check_cutoff`·`purge_targets`·`purge_drop_partition`·`purge_default_batch`, 시험용 `create_month_partition`, `public` 스키마 CREATE 회수 (여러 번 실행해도 안전) |
| `database/init_db.sh` | `ALL`에 `13` 추가 |
| `detector/__main__.py` | 한 회차 끝에 `retention.start_due(config)`(하루 한 번 정리 시도) |
| `services/dashboard.py` | `purge_stats`(옛 시간별 집계 행 삭제) 추가 |
| `services/events.py`, `services/threats.py` | `count_purged_links`, 위협 상세의 `purged_log_count` |
| `config.py`, `.env.example` | `STORAGE_PATH` |
| `VERSION` | 버전 문자열 파일(`0.122`) |
| `run.py` | `settings`, `system` Blueprint와 CLI 등록 |
| `tests/test_settings.py`, `test_settings2.py`, `test_selfwatch.py` | 영역 8 테스트 |

#### 프론트 (`frontend/`)

| 파일 | 역할 |
|---|---|
| `src/pages/SettingsPage.jsx` | 시스템 설정 화면: 화면 설정, 로그 관리, 경보 설정, 시스템 정보, 이력, 고급 설정. 예약된 단축이 있으면 주황색 안내와 취소 버튼 |
| `src/index.css`, `index.html` | 테마: 색을 CSS 변수로 바꾸고 라이트/시스템 값을 추가. `index.html`의 인라인 스크립트가 첫 화면의 깜빡임을 막고 **테마 값을 허용 목록으로만** 받는다. **Google Fonts 링크를 없애고 로컬 글꼴 목록만 쓴다**(외부 요청 없음) |
| `src/App.jsx`, `src/api.js` | 로그인 뒤 내 화면 설정을 한 번 받아 테마 적용(`applyTheme`), 설정을 각 화면에 전달 |
| `src/pages/LogsPage.jsx` | 정규화 이벤트 목록의 선택 칼럼을 설정에 따라 표시 |
| `src/pages/{Analysis,Dashboard,Reports,Password}Page.jsx` | 하드코딩 색을 테마 변수로 바꿈 |

### 8.3 설정값과 검증 메타데이터

`system_setting`(TB_25)의 모든 키는 **메타데이터**를 갖는다. 13이 열을 추가하고 값을 채운다(88개 키).

| 열 | 의미 |
|---|---|
| `value_type` | `int` / `bool` / `string` / `enum` / `time`(HH:MM) / `json` |
| `min_value`, `max_value` | `int`는 값 범위, `string`은 글자 수 범위 |
| `enum_values` | `enum`의 허용 값 목록(JSON) |
| `editable` | 화면에서 바꿀 수 있는지(기본 FALSE) |
| `category` | 화면에서 묶는 분류(`auth`, `log`, `collect`, `parse`, `detect`, `alert`, `analysis`, `dashboard`, `report`, `ui`, `system`) |

- **모든 키를 고급 설정 표에 보여 주지만, 메타데이터가 있고 `editable`인 키만 바꿀 수 있다.** 서버가 `validate()`로 검증한다. 형식·범위가 틀리면 400(`{key} 값은 정수여야 합니다.`, `... 값은 8 ~ 64 사이여야 합니다.`, `... 값은 HH:MM (00:00 ~ 23:59) 형식입니다.`), 읽기 전용이거나 `json`이면 400 `변경할 수 없는 설정입니다: ...`, 없는 키는 404, **키 형식이 `^[a-z0-9_.]{1,100}$`가 아니면 404**. `bool`은 JSON 불리언, `int`는 정수(불리언 제외)여야 한다.
- **읽기 전용(`editable = FALSE`) 키**: 잠금 키(`log.purge_lock_key`, `detect.advisory_lock_key`, `dashboard.stat_lock_key`), 프로세스 루프 주기(`collect.heartbeat_sec`, `parse.heartbeat_sec`, `detect.heartbeat_sec`), 바꾸면 처리가 깨지는 값(`parse.default_timezone`, `parse.self_target_name`, `detect.startup_lookback_min`), 파일을 읽는 값(`report.font_path`, `report.font_index`. 글꼴 경로는 `.env` `REPORT_FONT_DIRS`로도 제한된다). 부록 A의 "화면 편집" 열에 표시했다.
- **범위는 운영에서 안전한 값으로 좁혔다**(보안 점검): 예) `auth.lock_minutes` 5~1,440(1분 잠금은 무차별 대입 방어가 안 된다), `parse.clock_skew_warn_sec` 0~3,600, `detect.regex_timeout_ms` 10~1,000, `detect.regex_timeout_max_per_run` 1~20, `system.heartbeat_stale_sec` 20~600(가장 긴 heartbeat 주기 10초보다 커야 한다), `report.max_live_hours` 2~100,000(진행 중인 현재 시각과 집계 지연 중인 직전 시각은 늘 원본에서 센다), `log.purge_timeout_ms` 10,000~300,000.
- **함께 맞아야 하는 쌍**(한쪽을 바꿀 때 다른 쪽 현재 값과 비교, 어기면 400):

| 작은 쪽 | 큰 쪽 | 조건 |
|---|---|---|
| `auth.password_min_length` | `auth.password_max_length` | 작은 쪽 ≤ 큰 쪽 |
| `auth.session_idle_min`(분) | `auth.session_absolute_hours`(시간) | 작은 쪽 ≤ 큰 쪽 × 60 |
| `ui.session_refresh_sec`(초) | `auth.session_idle_min`(분) | 작은 쪽 **<** 큰 쪽 × 60 (세션 확인 주기가 미사용 만료보다 짧아야 한다) |
| `report.preview_max_concurrent` | `report.max_concurrent` | 작은 쪽 ≤ 큰 쪽 |
| `dashboard.refresh_min_sec` | `dashboard.refresh_sec` | 작은 쪽 ≤ 큰 쪽 |
| `collect.heartbeat_sec` / `parse.heartbeat_sec` | `collect.heartbeat_stale_sec` / `parse.heartbeat_stale_sec` | 신호 주기 ≤ 비정상 판정 기준(아니면 늘 비정상) |
| `detect.default_window_sec` | `detect.time_window_max_sec` | 작은 쪽 ≤ 큰 쪽 |

- **13이 하는 보정**: 정수 설정이 실수(`5.0`)로 저장돼 같은 값을 다시 저장할 수 없던 값을 정수로 바꾸고, **범위 밖에 남은 정수 값은 범위 안으로** 맞춘다(알림 `NOTICE`, 값은 `least(greatest(...))`로 한계값). 시험이나 직접 수정이 남긴 값이 계속 쓰이지 않게 한다. 예전 기본값 `log.purge_timeout_ms` 600000은 300000으로 맞춘다.
- **변경 기록**: 값이 바뀌면 `updated_by`, `updated_at`을 채우고 `admin_audit_log`에 이전·이후 값을 남긴다(메뉴 `시스템 설정`, `설정 key: 이전 → 이후`). 같은 값이면 아무 일도 하지 않는다.
- **반영 시점**: 값을 바꾸면 그 프로세스의 캐시는 바로 비우고(`settings.clear_cache()`), 다른 프로세스(수집기·파서·탐지기·다른 웹)는 `SETTINGS_CACHE_SEC`(60초) 안에 반영한다. 응답과 목록에 `applied_within_sec`(60)를 담아 화면이 안내한다. **`.env` 값(환경변수)은 화면에서 바꿀 수 없다**(0.3 원칙, 재시작이 필요).
- **ADMIN만** 목록을 읽고 바꾼다. 응답 항목에 예약된 변경이 있으면 `pending`(새 값, 예약자, 예약·적용 시각)이 들어 있다(8.4.2).

### 8.4 로그 보관 기간과 자동 정리 (Q2)

`log.retention_days`(기본 90, 범위 7~3650)보다 오래된 로그를 지운다. 매일 `log.purge_time`(KST, 기본 `03:00`) 이후에.

#### 8.4.1 정리의 구조

**누가 언제 하나**

- **탐지기 프로세스가** 한다. 한 회차(10초)가 끝날 때마다 `retention.start_due()`가 부르는데, 1분에 한 번만 확인하고(`CHECK_EVERY_SEC` 60) 정리는 **별도 스레드**(`log-purge`)에서 한다. 정리가 오래 걸려도 탐지 회차를 막지 않는다. 자기 연결을 쓰고 예외를 내지 않는다(로그에는 오류 **분류만** 남긴다).
- **오늘 해야 하는가**(`_due`): 오늘(KST) `log.purge_time`이 지났고, **오늘 아직 다 끝내지 못했고**(`parse_cursor` `log_purge` = 마지막으로 **다 끝낸** 날 `yyyymmdd`), 시도 간격·횟수 안이어야 한다. 시도는 `parse_cursor` `log_purge_try`(`yyyymmdd × 100 + 횟수`, 갱신 시각 = 마지막 시도)에 **시작 전에** 기록한다.
- **재시도**: 덜 끝나면(잠금 대기 초과 등으로 건너뛴 대상이 있으면) `log.purge_retry_min`(10분) 뒤 다시, **하루 최대 `log.purge_max_attempts`(6)번**. 횟수를 다 쓰면 다음 날. 이전 설계(실행 전에 오늘을 완료로 표시)와 달리 **완료 기준**이라 일부만 끝난 날은 다시 한다.
- **중복 방지**: 세션 advisory lock `log.purge_lock_key`(5200719). 다른 프로세스나 CLI가 정리 중이면 건너뛴다.
- **13 적용 전**: 정리 함수가 없으면 아무것도 하지 않는다.

**기준 시각(`cutoff`)**: `now() − max(log.retention_days, 7일) − 1분`을 **DB의 `now()`로** 계산한다(파이썬 시계로 계산하면 트랜잭션 시작 시각보다 늦어 DB 검사에 걸린다. 1분은 그 여유).

**무엇을 지우나**

| 대상 | 동작 |
|---|---|
| `raw_log`(`received_at`), `normalized_event`(`event_time`), `parse_result`(`created_at`)의 **월 파티션** | 파티션 범위의 끝이 `cutoff` 이전이면 **파티션 통째로 `DROP`**(행 삭제보다 빠르고 공간이 바로 돌아온다) |
| 위 테이블의 **DEFAULT 파티션** | 지우지 않고 `cutoff` 이전 행만 **배치로 `DELETE`**(한 트랜잭션에 `log.purge_batch_rows`(10,000)행까지, 지운 행이 배치보다 적을 때까지 반복) |
| `stat_event_hourly`, `stat_raw_hourly`, `stat_hour_state`(6장 시간별 집계) | `cutoff`가 속한 달의 시작(UTC) **이전** 행을 삭제(`dashboard.purge_stats`) |
| **지우지 않는 것** | `threat_event`, `alert`, `alert_history`, `severity_override`, `report`, `admin_audit_log`, `login_history` |

- `threat_event_link`는 `normalized_event`를 FK로 참조하지 않으므로(애플리케이션 보장, 04) 파티션 DROP을 막지 않고, **탐지 근거로 남는다**. 원본이 없어진 근거는 위협 상세가 `purged_log_count`(사라진 이벤트 수)로 알려 주고 화면은 "보관 기간 경과로 삭제됨"이라고 보여 준다.

**대상 하나 = 트랜잭션 하나, 잠금 대기 상한**

예전 설계는 함수 하나가 모든 파티션을 한 트랜잭션에서 지웠다. 그러면 부모 테이블의 `AccessExclusiveLock`이 커밋까지 남아 수집·파싱·탐지가 멈춘다. 지금은 DB 함수가 **대상 하나만** 처리하고 앱(`services.retention`)이 호출마다 `lock_timeout`(`log.purge_lock_timeout_ms`, 5,000ms)과 `statement_timeout`(`log.purge_timeout_ms`, 300,000ms)을 건 뒤 **바로 커밋**한다. 잠금을 못 얻거나 시간이 넘으면 그 대상은 **건너뛰고**(`skipped_partitions`에 기록) 나머지를 계속한다. 건너뛴 대상이 없어야 "완료"다. 결과는 `complete`로 돌려준다.

| DB 함수(소유자 권한 `SECURITY DEFINER`) | 하는 일 |
|---|---|
| `purge_check_cutoff(cutoff)` | **cutoff 하한 검사.** `now() − max(7, log.retention_days)일`보다 최근이면 예외. 아래 함수가 모두 먼저 부른다 |
| `purge_targets(cutoff)` | 지울 대상 목록(읽기만): 파티션과 행 수, DEFAULT는 cutoff 이전 행 수 |
| `purge_drop_partition(part, cutoff)` | 파티션 하나를 다시 검증(세 로그 테이블의 월 파티션이고 범위 전체가 cutoff 이전)하고 `DROP`. 지운 행 수를 돌려준다 |
| `purge_default_batch(parent, cutoff, batch)` | DEFAULT 파티션에서 cutoff 이전 행을 batch행까지 `DELETE`(`ctid`로). 인수를 검사(부모 3개, batch 1~1,000,000) |
| `create_month_partition(parent, month)` | **시험용.** 그 달 파티션 생성. 세 테이블, 현재 ±24개월만 |

- **`DETACH PARTITION ... CONCURRENTLY`는 쓰지 않았다.** 이 명령은 트랜잭션 블록이나 함수 안에서 실행할 수 없고 소유자 권한이 필요한데 앱 롤은 소유자가 아니다. 대신 파티션 하나 = 짧은 트랜잭션 하나 + 잠금 대기 상한으로 부모 잠금이 길게 남지 않게 했다.
- **앱이 cutoff를 잘못 계산해도 DB가 막는다**: 모든 함수가 `purge_check_cutoff`를 부르므로 보관 기간(최소 7일)보다 최근 시각으로는 아무것도 지울 수 없다.
- **`search_path`와 `public.` 한정**: 함수는 `search_path = pg_catalog, public, pg_temp`로 고정하고 함수가 만들고·지우고·읽는 객체는 모두 `public.`을 붙인다. 처음에는 이름만 써서 `CREATE TABLE`이 **`pg_catalog`에 만들려다 권한 오류**가 났다(`pg_catalog`가 맨 앞이라 이름만 쓰면 그쪽이 대상이 된다. `pg_catalog`를 맨 앞에 두는 것은 가짜 함수·연산자가 앞에 끼어들지 못하게 하는 안전한 순서다).
- **`public` 스키마 CREATE 회수(설치 절차)**: `SECURITY DEFINER` 함수 이름 앞에 끼어들 객체를 아무나 `public`에 못 만들게 한다. 스키마 소유자(보통 `postgres`)가 DB마다 한 번 실행한다(8.13). 13은 실행 롤이 소유자일 때만 직접 하고 아니면 안내 `NOTICE`만 남긴다.

**기록과 CLI**

- 정리하면 `admin_audit_log`에 `PURGE`(대상 `log_retention`, 작업자 NULL = 시스템, 요약 `로그 보관 기간 정리: 파티션 N개 삭제[, M개 다음에 다시] (기준 ...)`)를 남긴다. 탐지기 로그에는 `로그 보관 기간 정리: 파티션 N개 삭제, 건너뜀 M, 집계 행 {...}`.
- **CLI**: `flask --app run purge --dry-run`은 지울 파티션·행 수를 JSON으로 보여 준다(감사 없음). `flask --app run purge`는 지금 정리한다(같은 잠금. 다른 프로세스가 정리 중이면 `다른 프로세스가 정리 중입니다.`).
- **한계**: 월 단위라서 데이터가 보관 기간보다 **최대 약 한 달 더 남는다**(월 전체가 기준 이전이어야 DROP. DEFAULT 파티션만 행 단위).

#### 8.4.2 보관 기간 단축은 유예 뒤 적용한다 (Q6 a)

정리는 되돌릴 수 없다. 보관 기간을 줄이는 것은 "증거를 빨리 지우는" 일이므로(공격자가 흔적을 지우려 할 수 있다) **늘리기와 줄이기를 다르게** 다룬다.

| 변경 | 동작 |
|---|---|
| **늘리기**(같은 값 포함) | **바로 적용.** 기다리던 단축 예약이 있으면 **취소**하고 감사 `CANCEL` |
| **줄이기** | **바로 적용하지 않고 예약.** `log.retention_reduce_delay_days`(기본 7, 범위 1~90)일 뒤 적용 |

- 대상 키: `log.retention_days`와 `log.retention_reduce_delay_days` 자체(유예 일수를 줄여 우회하지 못하게 같은 유예를 쓴다).
- **예약**은 `setting_pending_change`(설정 키 1행: 새 값, 예약한 관리자, 예약 시각, 적용 시각)에 저장하고 `PUT /api/settings/<key>`가 **202**와 안내(`보관 기간 단축은 N일 뒤(시각) 적용됩니다. 그 전에 취소할 수 있습니다.`)를 돌려준다. 이미 예약이 있으면 **교체**한다(감사에 "기존 예약 교체").
- **취소**: `DELETE /api/settings/<key>/pending` — **ADMIN 누구나**(예약한 사람이 아니어도). 없으면 404. 감사 `CANCEL`.
- **적용**: 정리 스레드(`retention.run_due`/`run`)가 정리 전에 `apply_due_changes`로 적용 시각이 지난 예약을 적용한다. 정리 시각이 아니어도 1분마다 확인한다. 적용은 감사 `UPDATE`(요약 `보관 기간 단축 적용 (예약 ...): key 이전 → 이후`)이고 **작업자는 예약한 관리자**(`audit(actor_id=)`)다.
- **알림**: 예약할 때의 감사 `action`이 `RETENTION_REDUCE`다. 파서의 DB 감시(`selfwatch`, 3.9)가 이를 자체 이벤트 **`siren_retention_reduce`**(AUTH, HIGH, ATT&CK T1070)로 만들고, 13이 시드한 탐지 규칙 **`SIEM 로그 보관 기간 단축`**(CONDITION, HIGH, 억제 0)이 위협·경보로 올린다. **syslog 자체 기록으로는 보내지 않는다**(`selflog=False`. siren 접두 syslog 줄은 위조할 수 있기 때문이다, Q16과 같은 이유). 파서가 켜져 있어야 이벤트가 생긴다.
- **화면**: 예약된 단축이 있으면 설정 화면에 **주황색 안내**(`보관 기간 N일 → M일 단축 예정 ...`)와 **취소 버튼**이 보인다.

### 8.5 경보 정책 (Q3 a)

위험 등급별로 경보를 언제 만들지(`alert_policy`, 5.6.2)를 설정 화면에서 바꾼다.

- **읽기는 모든 역할**(`GET /api/settings/alert-policy`), **변경은 ADMIN만**(`PUT`). 응답에 `modes`(`IMMEDIATE`/`THRESHOLD`/`NONE`)와 상한(`threshold_count_max`, `threshold_window_max_sec`)이 들어 있다.
- 본문 `{"content": [{severity, alert_mode, threshold_count?, threshold_window_sec?}]}`에서 **준 등급만** 바꾼다. 검증: 알 수 없거나 중복된 등급 400, 알 수 없는 방식 400. **`THRESHOLD`**는 건수 `1 ~ alert.threshold_count_max`(10,000), 시간 창 `60 ~ alert.threshold_window_max_sec`(86,400초) 정수가 필요하다. 그 밖의 방식은 건수·시간 창을 비운다(NULL).
- 바뀐 등급만 `UPDATE`하고 `admin_audit_log`에 이전·이후를 남긴다(`경보 정책 HIGH: IMMEDIATE → THRESHOLD`). **새로 만드는 경보에만 적용**된다(이미 있는 경보는 그대로).
- **탐지 임계값은 여기서 바꾸지 않는다.** `GET /api/settings/thresholds`가 활성 탐지 규칙의 이름·방식·임계·시간 창·등급을 **읽기 전용**으로 요약하고, 화면은 규칙 화면(5장)으로 가는 링크를 둔다. 규칙 변경은 ADMIN이 규칙 화면에서 한다.

### 8.6 화면 설정: 테마와 목록 칼럼 (Q4)

사용자마다 따로 저장한다(`user_preference`, TB_22. 모든 역할이 자기 것만).

| 설정 | 값 | 쓰임 |
|---|---|---|
| `theme` | `light` / `dark` / `system`(OS 설정을 따름). 기본 `system` | 전체 화면 색 |
| `list_columns` | `target_name`, `event_type`, `source_ip`, `user_account`, `severity` 각각 true/false. 기본 모두 표시 | 로그 조회 화면의 **정규화 이벤트** 목록 칼럼(발생 시각은 항상) |

- **API**: `GET/PUT /api/settings/preferences`. 부분 수정: `{"theme": "dark", "list_columns": {"user_account": false}}`. 검증(400): `theme`·`list_columns` 밖의 키, 알 수 없는 테마, 허용 목록 밖의 칼럼(`알 수 없는 칼럼입니다: ...`), 불리언이 아닌 값. DB에는 테마를 `LIGHT`/`DARK`/`SYSTEM`으로 저장한다(13이 CHECK를 `SYSTEM` 포함으로 바꾸고 기본값을 `SYSTEM`으로 한다. 예전 기본값이 `DARK`로 들어간 행은 사용자가 고른 것이 아니므로 처음 한 번만 `SYSTEM`으로 옮긴다).
- **대시보드 설정과 같은 표를 쓰지만 서로 덮어쓰지 않는다.** 이 API는 `theme`·`list_columns`만, 6장의 대시보드 설정은 `dashboard_period`·`dashboard_widgets`만 고치고(한 문장 UPSERT, JSON은 병합), 서로의 열을 건드리지 않는다(테스트가 "갱신 손실 없음"을 확인).
- **외부 글꼴을 쓰지 않는다.** 이전 `index.html`은 Google Fonts를 불러왔다(방문자 IP·사용 사실이 외부로 나간다). 링크를 없애고 로컬 글꼴 목록(`font-family`)만 쓴다. 외부 요청이 없다.
- **칼럼 숨기기는 화면 편의일 뿐이다.** VIEWER에게 가려지는 계정·원문은 서버가 따로 강제한다(3.8.1). 칼럼을 켜도 마스킹된 값이 나오지 않는다.
- **테마 구현**: `index.css`의 색을 모두 CSS 변수(`--bg`, `--surface`, `--text` 등)로 바꿨다. 기본(다크) 값은 `:root`, `:root[data-theme="light"]`, `system`이면 `@media (prefers-color-scheme: light)`에서 라이트 값을 덮는다. **첫 화면 깜빡임 방지**: `index.html`의 인라인 스크립트가 React가 뜨기 전에 `localStorage`의 `theme`을 `<html data-theme>`에 적용한다. **허용 목록(`light`/`dark`/`system`) 밖의 값이면 `system`**을 쓴다(저장소 값을 그대로 속성에 넣지 않는다). `applyTheme()`도 같다. 로그인 뒤 `App.jsx`가 서버의 설정을 받아 `applyTheme()`으로 적용하고 `localStorage`에도 저장해 다음 접속의 첫 화면에 쓴다(로그아웃하면 비워 다음 사용자 것을 다시 받는다).

### 8.7 시스템 상태·버전·저장 공간 (Q5)

#### 상태와 버전 `GET /api/system/status` (모든 역할)

- `service_status`의 모든 행(수집기·파서·탐지기·...)을 돌려준다. 항목: `service_code`, `name`, `status`, `version`, `message`, `last_heartbeat_at`, `stale`, `healthy`. **`message`는 ADMIN에게만**(수집 포트·오류 분류 같은 내부 정보)이고 그 밖의 역할에는 `null`이다. 탐지기가 `service_status`에 쓰는 오류 메시지는 **오류 분류(예외 클래스 이름)만** 담는다(경로·쿼리 같은 내용을 싣지 않는다).
- **비정상 판정**: 마지막 heartbeat가 `system.heartbeat_stale_sec`(기본 30초, 범위 10~600)보다 오래됐거나 상태가 `UP`이 아니면 `healthy: false`다. 프로세스가 죽어도 마지막 신호의 나이로 알 수 있다.
- 웹과 DB는 이 요청이 곧 확인이므로 항상 `UP`으로 덧붙인다(`WEB`, `DATABASE`).
- **버전**은 `backend/VERSION` 파일(`0.122`)을 한 번 읽어 둔다(없으면 `unknown`). 응답 `version`, 웹 항목의 `version`.
- 화면은 30초마다 불러 새로 고친다(`background`, 세션 비연장). **이 화면이 5장의 한계("탐지기 상태를 화면에 보여 주는 곳이 없다")를 해소한다.** 여전히 탐지기가 죽었을 때 알림을 보내지는 않는다.

#### 저장 공간 `GET /api/system/storage` (ADMIN)

- `database_bytes`(DB 전체 크기), `tables`(큰 테이블 상위 `system.storage_top_limit`(10)개, **파티션은 부모로 합산**), `disk`(경로, 전체·사용·여유 바이트), `note`.
- 디스크 경로는 `.env`의 **`STORAGE_PATH`**(비우면 `/`)다. 앱 롤은 PostgreSQL의 `data_directory`를 읽을 권한이 없어서 데이터 디렉터리를 직접 못 보므로 설정으로 가리키게 했다. **DB가 웹과 같은 호스트일 때만 의미가 있다**(`note`).

### 8.8 이력: 관리자 작업 이력, 로그인 이력

ADMIN만. 둘 다 **기간(`from`, `to`) 필수**이고 3장 로그 조회와 같은 규칙(최대 `ui.raw_search_max_days`일, 순서 오류는 400)이다. 권한을 기간 검증보다 먼저 검사한다(fail-closed). `page × size ≤ 1,000,000`, 쿼리 시간 상한(`limit_time`).

- `GET /api/system/audit-log?from=&to=&actor=&menu=&page=&size=`: `admin_audit_log`를 최신순으로. 항목: `audit_id`, `created_at`, `actor`(로그인 ID, NULL이면 시스템 자동), `menu`, `action`, `target`(`테이블:ID`), `summary`, `client_ip`, `before`, `after`. 응답에 `menus`(필터용 메뉴 목록). **"관리자 설정 변경 이력"은 `menu=시스템 설정`으로 거른 것**이다(설정값·경보 정책·보관 기간 정리가 이 메뉴로 남는다).
- **변경 전·후 값의 안전한 표시**(`_safe_value`): **중첩된 객체와 목록 안쪽까지** 키 이름에 `pass`, `pwd`, `secret`, `token`, `credential`, `hash`, `api_key`(`api-key`), `authorization`, `cookie`, `session`, `private`(대소문자 무시)가 들어 있으면 값을 `***`로 바꾸고, JSON이 `system.audit_value_max_chars`(2,000글자)를 넘으면 `{"_truncated": true, "preview": "..."}`로 자른다.
- `GET /api/system/login-history?from=&to=&login_id=&result=&page=&size=`: `login_history`. 항목: `history_id`, `created_at`, `login_id`, `login_id_masked`, `result`(`SUCCESS`/`FAIL`/`LOCKED`/`LOGOUT`/`EXPIRED`, 아니면 400), `fail_reason`, `client_ip`(없으면 `null`). **없는 계정으로 실패한 행(`FAIL`, 알려진 계정이 아님)의 입력 아이디는 앞 2글자 + `***`로 가리고 `login_id_masked: true`**다. 아이디 칸에 잘못 친 비밀번호가 들어 있을 수 있기 때문이다(3.8.1과 같은 이유).

### 8.9 API 명세

모든 경로는 `/api` 아래이고 로그인이 필요하다. 오류는 `{"error": 문장}`. 변경 요청은 JSON 본문(1.4)이다.

| 메서드·경로 | 권한 | 설명 |
|---|---|---|
| GET `/settings` | **ADMIN** | 모든 설정과 메타데이터(`key`, `value`, `description`, `value_type`, `min_value`, `max_value`, `enum_values`, `editable`, `category`, `updated_by`, `updated_at`), `applied_within_sec` |
| PUT `/settings/<key>` | **ADMIN** | 설정 하나 변경 `{"value": ...}`. 응답 `{setting, applied_within_sec}`(200). **보관 기간(`log.retention_days`, `log.retention_reduce_delay_days`) 단축은 202**와 `{setting, pending, message, ...}`(예약) |
| DELETE `/settings/<key>/pending` | **ADMIN**(누구나) | 단축 예약 취소(본문 없음). 없으면 404 |
| GET `/settings/alert-policy` | 로그인 | 경보 정책 5행과 상한 |
| PUT `/settings/alert-policy` | **ADMIN** | 경보 정책 변경(준 등급만) |
| GET `/settings/thresholds` | 로그인 | 활성 탐지 규칙의 임계값 요약(읽기 전용) |
| GET·PUT `/settings/preferences` | 로그인(자기 것만) | 테마·목록 칼럼 |
| GET `/system/status` | 로그인 | 서비스 상태·버전 |
| GET `/system/storage` | **ADMIN** | DB·테이블·디스크 |
| GET `/system/audit-log` | **ADMIN** | 관리자 작업 이력 |
| GET `/system/login-history` | **ADMIN** | 로그인 이력 |
| CLI `flask --app run purge [--dry-run]` | 서버에서 직접 | 보관 기간 정리 |

상태코드: 200, **202(단축 예약됨)**, 400(검증·쌍 검사 실패, 읽기 전용 키, 기간 오류), 401(로그인 안 함), 403(`관리자(ADMIN)만 변경할 수 있습니다.`), 404(없는 설정·형식이 틀린 키·예약 없음), 415(JSON 아님).

### 8.10 권한

| 기능 | ADMIN | ANALYST | VIEWER |
|---|---|---|---|
| 설정값 조회·변경(고급 표, 로그 관리) | O | X | X |
| 경보 정책 조회·임계값 요약 | O | O | O |
| 경보 정책 변경 | O | X | X |
| 내 화면 설정(테마·칼럼) | O | O | O |
| 시스템 상태·버전 | O | O | O |
| 저장 공간 | O | X | X |
| 작업 이력·로그인 이력 | O | X | X |
| 보관 기간 정리(CLI) | 서버에서 직접 | | |

화면은 역할에 따라 섹션을 숨기지만(예: 고급 설정·이력·저장 공간은 ADMIN에게만 표시, 경보 정책은 모두 보이되 비 ADMIN은 읽기 전용) 서버가 최종 검사한다. 시스템 설정은 ADMIN이 아니면 설정값·이력·저장 공간 API가 403이다.

### 8.11 테이블과 기록 규칙

- `system_setting`(TB_25): 키, 값(JSON), 설명, **메타데이터 6열**(8.3), `updated_by`, `updated_at`. 값 변경은 `admin_audit_log`에 남는다(설정 키 하나당 한 줄).
- `alert_policy`(TB_20): 변경하면 `updated_by`, `updated_at`을 채운다. 변경은 감사에 남는다.
- `user_preference`(TB_22): `theme`(`LIGHT`/`DARK`/`SYSTEM`), `list_columns`(JSON), 대시보드용 열은 6장.
- `setting_pending_change`: 보관 기간 단축 예약(설정 키 PK, 새 값, 예약한 관리자, 예약·적용 시각).
- `parse_cursor`의 `log_purge`(오늘까지 **다 끝낸** KST 날짜 `yyyymmdd`)와 `log_purge_try`(오늘 시도 횟수 `yyyymmdd × 100 + n`).
- `admin_audit_log`: 설정 변경(`UPDATE`, `system_setting`/`alert_policy`), 단축 예약(`RETENTION_REDUCE`)·예약 취소(`CANCEL`), 정리(`PURGE`, `log_retention`, 작업자 NULL). 모두 INSERT 전용(1.6.4)이다. 예약 적용의 작업자는 예약한 관리자다.

### 8.12 설계 근거

| 결정 | 이유 |
|---|---|
| **Q1 c 전용 양식 + 고급 표(메타데이터 검증)** | 자주 바꾸는 항목(보관 기간, 경보 정책, 테마)은 알아보기 쉬운 전용 양식으로, 나머지 전부는 고급 표로 보여 주되 **서버의 메타데이터**(`value_type`·범위·`editable`)를 통과한 키만 바꾸게 한다. 화면 검증은 편의이고 서버가 최종이다. 키마다 안전한 범위를 한 곳(13)에 모아 둔다. ADMIN만, 모든 변경 감사, 60초 안에 반영, `.env`는 화면에서 못 바꾼다 |
| 읽기 전용 키 | 잠금 키·루프 주기·시간대·내부 대상 이름·글꼴 경로처럼 바꾸면 처리가 깨지거나 파일을 읽게 되는 값은 보여 주되 바꾸지 못하게 한다 |
| **Q2 탐지기가 하루 한 번 정리, 월 파티션 DROP** | 이미 도는 프로세스에 붙여 새 서비스를 늘리지 않는다. 별도 스레드·자기 연결·잠금·시간 상한·실패해도 계속(탐지 불간섭). 행 `DELETE`보다 파티션 `DROP`이 빠르고 공간이 즉시 돌아온다. 위협·경보·감사·로그인 이력은 **증거와 책임 추적**이라 남긴다. 최소 7일로 실수로 전부 지우는 것을 막는다. 대가: 월 단위라 최대 한 달 더 남는다 |
| 정리를 `SECURITY DEFINER` 함수로 | 앱 롤에 테이블 소유 권한을 주지 않고, 지울 수 있는 대상을 세 로그 테이블의 파티션으로 못 박는다 |
| **Q3 a 경보 정책은 설정 화면에서** | 경보를 얼마나 모아 낼지는 운영 정책이라 설정 화면이 맞다. 탐지 임계값은 규칙의 일부이므로 규칙 화면으로 연결만 한다(읽기 전용 요약) |
| **Q4 테마·목록 칼럼은 사용자별** | 취향은 사용자마다 다르다. 색을 CSS 변수로 바꿔 라이트/다크/시스템을 같은 CSS로 처리한다. 첫 화면 깜빡임은 `localStorage`와 인라인 스크립트로 막는다. 칼럼 숨김은 편의이고 마스킹은 서버 몫 |
| **Q5 상태·버전은 전 역할, 저장·이력은 ADMIN** | 시스템이 살아 있는지는 누구나 알아야 하지만 DB 크기·테이블·로그인 이력·작업 이력은 운영 정보이므로 ADMIN. 계정 관리 UI는 만들지 않고 CLI를 유지한다(계정 생성은 드물고 사고 위험이 크다) |
| 작업 이력의 비밀 가림·자르기 | 변경 전/후 값에 비밀번호·토큰 같은 키가 있으면 `***`, 너무 크면 잘라서 이력 화면이 비밀을 새거나 느려지지 않게 |
| 시험 가능성 | `purge --dry-run`으로 지울 것을 먼저 본다 |
| **Q6 a 보관 기간 단축은 유예 뒤 적용, 늘리기는 바로** | 증거를 빨리 지우는 변경은 되돌릴 수 없고 공격자가 흔적을 지우는 수단이 될 수 있다. 줄이기를 N일 미룬 동안 누구든 ADMIN이 취소할 수 있게 하고, 예약 자체를 자체 이벤트·위협·경보로 올려 알린다. 늘리기는 안전하므로 바로 적용하고 대기 중인 단축 예약을 취소한다 |
| 정리를 대상마다 짧은 트랜잭션으로 | 한 트랜잭션에 몰아 지우면 부모 테이블 잠금이 길게 남아 수집·파싱·탐지가 멈춘다. `lock_timeout`을 걸고 못 얻으면 건너뛰고 나중에 다시 한다 |
| DB에서 cutoff 하한 검사 | 앱이 cutoff를 잘못 계산해도(버그, 변조) DB 함수가 보관 기간(최소 7일)보다 최근으로는 지우지 못하게 한다 |
| 쌍 검사와 좁은 범위 | 값 하나씩은 범위 안이어도 조합이 나쁠 수 있다(세션 확인 주기 > 미사용 만료 등). 서로 맞아야 하는 값은 함께 검사한다 |

#### 보안·안정성 대응 요약

| 항목 | 문제 | 대응 |
|---|---|---|
| 임의 설정 변경 | 범위 밖 값·잘못된 형식·잠금 키 변경으로 처리가 깨짐 | 메타데이터 검증, 읽기 전용 키, 비밀번호 쌍 검사, ADMIN 전용 |
| 정리의 과한 권한 | 앱 롤이 테이블을 임의로 지움 | `SECURITY DEFINER` 함수(대상 고정, `search_path = pg_catalog, public, pg_temp` + `public.` 한정, `PUBLIC` 회수), `public` 스키마 CREATE 회수 |
| 실수로 전부 삭제 | 보관 기간을 0·1일로 줌 | 최소 7일(메타데이터 + 코드 + **DB 함수 cutoff 하한 검사**) |
| 증적 삭제 시도 | 공격자가 보관 기간을 줄여 흔적을 지움 | 단축은 N일 유예 + 취소 가능, 예약이 자체 이벤트·위협·경보(`siren_retention_reduce`) |
| 정리가 서비스를 멈춤 | 부모 테이블 잠금이 길게 남음 | 대상별 트랜잭션, `lock_timeout` 5초, 못 얻으면 건너뜀 |
| 상태·이력으로 내부 정보 노출 | `message`의 포트·오류, 이력의 잘못 친 아이디, 중첩 값의 비밀 | `message` ADMIN 전용·오류 분류만, 입력 아이디 가림, `_safe_value`가 목록·중첩 안쪽까지 가림 |
| 외부 요청 | 외부 글꼴 로드로 방문 정보 유출 | Google Fonts 제거, 로컬 글꼴 |
| 정리가 탐지를 막음 | 정리가 오래 걸리거나 실패 | 별도 스레드, 자기 연결, 300초 상한, 실패해도 계속, 완료 기준 재시도(10분 간격, 하루 6번) |
| 중복 정리 | 탐지기·CLI가 동시에 정리 | 세션 advisory lock |
| 이력 화면의 비밀 노출 | 감사 값에 토큰·비밀번호 | 키 이름 규칙으로 `***`, 길이 상한 |
| 정보 노출 | 저장 공간·이력을 비 ADMIN이 봄 | ADMIN 전용, 기간 검증보다 권한을 먼저 |
| 화면 설정 주입 | 임의 키·값 | 칼럼 허용 목록, 테마 3가지, 불리언만 |

### 8.13 운영

- **`public` 스키마 CREATE 회수(설치 절차, DB마다 한 번)**: `SECURITY DEFINER` 함수 이름 앞에 끼어들 객체를 아무나 만들지 못하게 한다. 스키마 소유자(보통 `postgres`)가 실행한다. 개발 VM의 두 DB(운영용·시험용)에 실행했다.

```
user@vm:~$ sudo -u postgres psql -d siren_db -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO siren_db;"
```

  13을 소유자가 아닌 롤로 실행하면 `public 스키마 CREATE 권한 회수는 스키마 소유자가 해야 합니다` `NOTICE`만 남기고 넘어간다(위 명령을 따로 실행). 여러 번 실행해도 안전하다.
- **DB 적용**: `./init_db.sh siren_db 13 99`. 13은 01~12 다음, 99 앞에서 실행한다. 정리 함수의 `EXECUTE` 권한을 앱 롤에 주려고 psql 변수 `app_role`이 필요하다(`init_db.sh`가 넘긴다. 직접 실행하면 변수를 준다). 여러 번 실행해도 안전하고(메타데이터는 같은 값으로 덮어쓰고 설정 **값**은 건드리지 않음), 새 함수가 생겼으므로 **99를 다시** 실행한다. 전체 목록(`--test` 포함)은 `01 02 04 05 06 07 08 09 10 11 12 13 99`다.
- **탐지기를 새 코드로 재시작**한다. 이후 매일 `log.purge_time`에 정리한다. 재시작 직후 이미 시각이 지났고 오늘 안 했다면 곧 한 번 돌며 `로그 보관 기간 정리: 파티션 N개 삭제`가 로그에 남는다(검증에서는 0개).
- **처음 적용하기 전에 확인**: `flask --app run purge --dry-run`으로 지울 파티션과 행 수를 본다. 보관 기간(`log.retention_days`)을 줄이면 **N일(기본 7일) 뒤 적용**되고 그 뒤 다음 정리에서 지워진다(8.4.2). 예약 알림 이벤트가 생기려면 파서가 켜져 있어야 한다.
- **`.env`**: `STORAGE_PATH`(디스크 사용량 경로, 비우면 `/`). 바꾸면 웹을 재시작한다.
- **버전**: `backend/VERSION`을 릴리스 때 올린다(현재 `0.122`).
- 설정을 바꾸면 최대 60초 안에 모든 프로세스에 반영된다. 즉시 필요하면 해당 프로세스를 재시작한다.

### 8.14 검증 결과 (개발 VM, 2026-11-30)

- 13을 적용했고 **설정 88개 키 모두에 메타데이터가 있다**(`test_every_key_has_metadata`).
- 탐지기를 재시작하자 정리가 실행되어 `파티션 0개 삭제`가 로그에 남았다(이 환경에는 보관 기간을 넘은 파티션이 없다). `purge --dry-run`이 동작한다.
- `tests/test_settings.py` 항목: 모든 키의 메타데이터, 검증 행렬(범위·형식·읽기 전용), 알 수 없는 키·본문, 비밀번호 길이 쌍, ADMIN 전용과 감사, 경보 정책 검증과 역할, 경보 정책이 새 위협에 적용됨, 화면 설정 검증·격리·갱신 손실 없음, 정리 dry-run 후 DROP, CLI dry-run, 최소 보관 7일, 하루 한 번 실행, 상태 stale 판정, 저장 공간 ADMIN 전용, 감사·로그인 이력, 감사 값 가림·자르기.
- 전체 pytest(2026-11-30): **1009 passed·4 skipped (실패 1건은 시험 가정 수정 후 재실행 통과, xfail 1건은 이후 수정)**. 실패 1건은 `test_dashboard2.py`의 시험 가정(대시보드 백필이 이제 가장 오래된 원본부터 시작)이 낡은 것이어서 시험을 고친 뒤 대시보드·설정 시험 279 passed로 다시 통과했고, xfail 1건(감사 값의 `pwd` 가림)은 이후 코드를 고쳐 해소했다.
- 보안 보강(대상별 트랜잭션·잠금 대기 상한, DB cutoff 하한 검사, `search_path` 고정과 `public.` 한정, 쌍 검사·범위 조정, 상태 `message`·이력 아이디·감사 값 가림, 단축 예약과 알림 규칙, 테마 허용 목록, 외부 글꼴 제거)이 모두 반영된 코드 기준이다.

---

## 9장 설치·배포

영역 1~8의 기능 구현이 끝난 뒤의 **이행 작업**이다. 기능정의서 No는 없고(WBS 5.x), 인터넷이 없는 서버에 **번들 하나(`siren-<버전>-<os>.tar.gz`)로** 웹·수집기·파서·탐지기·PostgreSQL·nginx(HTTPS)·rsyslog 연동까지 한 번에 설치하고, 업그레이드와 제거도 스크립트로 하게 한다. 지원 OS는 **Ubuntu 22.04(`ubuntu22`)와 Rocky Linux 9(`rocky9`)** 두 가지다.

> 이 장은 `feature/install` 브랜치의 커밋하지 않은 변경 상태(`deploy/`, `tools/build_bundle.sh`, `backend/wsgi.py` 등)를 읽고 썼다. 코드와 이 문서가 다르면 코드를 기준으로 한다. 버전은 이 작업이 커밋될 때 v0.123이 된다(`backend/VERSION`은 아직 `0.122`).
> **실제 깨끗한 Ubuntu·Rocky VM에서 번들을 만들고 설치·업그레이드·제거해 본 결과는 이 문서에 없다.** 9.15에 확인하지 못한 것을 모았다.

### 9.1 개요와 구성 파일

| 파일 | 역할 |
|---|---|
| `tools/build_bundle.sh` | 빌드 VM에서 번들(`.tar.gz`)과 해시 파일을 만든다 (9.2) |
| `deploy/install.sh` | 설치·업그레이드(`--upgrade`). 번들 루트에도 같은 파일이 복사된다 (9.3) |
| `deploy/uninstall.sh` | 제거, `--purge`는 DB·설정·데이터까지 (9.13) |
| `deploy/answers.env.example` | 비대화형 설치용 답변 파일 견본 (9.3) |
| `deploy/systemd/*.service`, `siren-partitions.timer` | 웹·수집기·파서·탐지기 서비스, 파티션 타이머 (9.6, 9.7) |
| `deploy/nginx/siren.conf`, `siren-headers.conf` | HTTPS 리버스 프록시, 보안 헤더 (9.8) |
| `deploy/rsyslog/90-siren.conf` | 이 서버의 인증 로그를 수집기로 전달 (9.10) |
| `deploy/README.md` | 운영자용 요약 |
| `backend/wsgi.py` | 운영 WSGI 진입점(`gunicorn wsgi:app`) + `ProxyFix` (9.9) |
| `backend/requirements.txt` | `gunicorn==23.0.0` 추가 |
| `backend/database/14_ops.sql` | `ensure_partitions_ahead()` (9.7) |
| `backend/database/init_db.sh` | `ALL`에 14 추가, `RERUN` 목록, `--rerun`, `SIREN_PSQL` (9.4, 9.12) |
| `backend/services/rules.py` | Python 3.11의 원자 그룹 `(?>...)`을 ReDoS 검사가 들여다보게 함 (9.14) |

```mermaid
flowchart LR
    B["빌드 VM (인터넷 O)<br/>build_bundle.sh"] -- "siren-버전-os.tar.gz<br/>+ .sha256 (별도 경로로 전달)" --> T["대상 서버 (인터넷 X)<br/>install.sh"]
    T --> S1["/opt/siren<br/>app · venv · deploy"]
    T --> S2["/etc/siren<br/>siren.env · tls"]
    T --> S3[("PostgreSQL<br/>local 또는 remote")]
    T --> S4["systemd 5 + timer<br/>nginx · rsyslog"]
```

### 9.2 번들 만들기 (`tools/build_bundle.sh`)

**빌드 VM은 대상과 같은 OS(ubuntu22 또는 rocky9)의 깨끗한 VM이고 인터넷이 필요하다.** OS 패키지 의존성을 빌드 VM의 패키지 관리자로 풀기 때문에 OS가 다르면 스크립트가 거부한다(`--os`와 VM의 OS가 다르면 오류). OS마다 번들을 따로 만든다.

```
build@vm:~/capstone$ tools/build_bundle.sh                  # --os 는 /etc/os-release 로 자동 판별
build@vm:~/capstone$ tools/build_bundle.sh --worktree       # 커밋 전 시험용 (작업 트리의 git 추적 파일)
build@vm:~/capstone$ tools/build_bundle.sh --out /tmp/dist
```

| 옵션 | 의미 |
|---|---|
| `--os ubuntu22\|rocky9` | 기본은 자동 판별. 빌드 VM과 다르면 오류 |
| `--out DIR` | 기본 `<저장소>/dist` |
| `--worktree` | HEAD 대신 작업 트리의 **git 추적 파일**(스테이징 포함, **미추적 제외**)로 만든다. 새 파일(예: `deploy/`)은 `git add` 뒤에 쓴다 |

사전 준비(빌드 VM): 공통 `git tar gzip sha256sum`, Node.js 20.19+ 또는 22.12+(vite 7)와 npm. ubuntu22는 `python3.10 python3.10-venv dpkg-dev`, rocky9는 `python3.11 python3.11-pip dnf-plugins-core createrepo_c`. 스크립트가 필요한 명령과 Node 버전을 먼저 검사한다. `sudo`는 `apt-get update`와 `dnf module enable`, Rocky 서명 키 가져오기에만 쓴다.

#### 번들 구조

```
siren-<버전>-<os>/
├── install.sh              ← deploy/install.sh 복사본
├── app/
│   ├── VERSION             ← backend/VERSION
│   ├── backend/            ← git 추적 파일만 (tests · requirements-dev.txt · .env · __pycache__ 제외)
│   └── frontend/dist/      ← npm ci && npm run build 결과
├── wheels/                 ← requirements.txt 의 모든 .whl (전이 의존성 포함) + requirements.lock
├── pkgs/<os>/              ← OS 패키지 + 전체 의존성 + 로컬 저장소 색인 + MANIFEST + FONT_PATH
├── deploy/                 ← capstone/deploy
└── SHA256SUMS
```

버전은 `backend/VERSION`(기본은 HEAD의 것). 파일 이름은 `siren-<버전>-<os>.tar.gz`, 같은 폴더에 `<이름>.tar.gz.sha256`이 생긴다. 커밋되지 않은 변경이 있고 `--worktree`가 아니면 "HEAD 기준" 경고를 낸다.

#### 단계

1. **소스**: `git archive HEAD`(또는 `--worktree`의 `git ls-files`)로 추출해 추적 파일만 쓴다. `tests`·`requirements-dev.txt`·`.env`·`__pycache__`를 뺀다.
2. **프런트**: `npm ci && npm run build`.
3. **파이썬 wheel**: 빌드 VM의 대상 파이썬(ubuntu22 3.10, rocky9 3.11)으로 `pip wheel --only-binary=:all:`. 바이너리 wheel이 없는 패키지가 있으면 **빌드 VM에서** 소스로 wheel을 만든다(경고). 번들에는 `.whl`만 들어간다(다른 파일이 섞이면 오류).
   - **`wheels/requirements.lock`**: wheels의 모든 wheel을 `이름==버전`으로 고정한 목록. 같은 패키지의 wheel이 두 버전이면 오류.
   - **오프라인 설치 시험**: 새 venv에 `--no-index --only-binary=:all:`로 lock과 `requirements.txt`를 함께 설치하고 `pip check`까지 통과해야 한다. lock이 앱의 요구를 만족한다는 증거다.
4. **OS 패키지와 의존성**
   - ubuntu22: `apt-cache depends --recurse`(Recommends·Suggests 제외)로 의존성 전체 이름을 얻고 `apt-get download`. 설치 쪽도 `--no-install-recommends`다. `dpkg-scanpackages`로 `Packages.gz` 색인을 만든다. 패키지는 `postgresql-14 postgresql-client-14 nginx python3.10 python3.10-venv openssl rsyslog fonts-noto-cjk curl`. `MANIFEST`에 서명된 apt 저장소의 URI·크기·해시를 남긴다.
   - rocky9: `dnf module enable postgresql:15` 뒤 `dnf download --resolve --alldeps`(빌드 VM에 이미 설치된 의존성도 받는다). 패키지는 `postgresql-server postgresql nginx python3.11 python3.11-pip openssl rsyslog google-noto-sans-cjk-ttc-fonts policycoreutils-python-utils curl`. **모든 rpm을 `rpm -K`로 Rocky 키 서명 검증**하고(키가 rpmdb에 없으면 `rpm --import`) 하나라도 어긋나면 중단한다. `createrepo_c`로 저장소 색인. 모듈 메타데이터(`modules.yaml`)는 넣지 않는다.
   - 두 OS 모두 보고서 글꼴(`NotoSansCJK-Regular.ttc`) 경로를 패키지 목록에서 찾아 `pkgs/<os>/FONT_PATH`에 적는다(설정 `report.font_path`가 이 값으로 채워진다, 9.3).
5. **권한·체크섬·압축**: 디렉터리 0755, 파일 0644, 스크립트(`*.sh`와 `deploy/` 아래 `#!` 파일) 0755. `SHA256SUMS`(번들 안 모든 파일, `SHA256SUMS` 자신 제외). `tar --owner=0 --group=0 --numeric-owner --sort=name`으로 소유자를 root로 고정해 압축하고, 같은 폴더에 `sha256sum` 결과 파일을 만든다.

#### 해시는 별도 경로로 전달한다

번들 안의 `SHA256SUMS`는 **압축을 푼 파일이 번들과 같은지**만 말해 준다. 번들 자체를 누군가 바꾸면 `SHA256SUMS`도 같이 바꿀 수 있다. 그래서 `.tar.gz.sha256`(또는 그 안의 해시 값)은 **번들과 다른 경로**(메일·메신저·문서 등)로 전달하고, 설치 전에 `sha256sum -c`로 확인한다. 같은 경로로 보내면 위·변조를 막지 못한다(스크립트도 끝에 이 알림을 출력한다).

### 9.3 설치 흐름과 답변

```
root@server:~# tar xzf siren-0.123-ubuntu22.tar.gz && cd siren-0.123-ubuntu22
root@server:~/siren-0.123-ubuntu22# ./install.sh                         # 대화형
root@server:~/siren-0.123-ubuntu22# ./install.sh --config answers.env    # 답변 파일 (비밀번호는 묻거나 환경변수)
root@server:~/siren-0.123-ubuntu22# ./install.sh --upgrade               # 업그레이드 (9.12)
```

root로 실행한다. `set -euo pipefail`, `umask 077`. 이미 `/opt/siren/app`이 있으면 `--upgrade`를 쓰라며 거부한다.

#### 순서

| 단계 | 내용 |
|---|---|
| 번들 검증 | 번들에 **심볼릭 링크가 있으면 거부**. 번들을 `/root/siren-install.XXXXXX`(0700)로 복사해 `SHA256SUMS`를 `--strict`로 검증하고, **목록에 없는 파일(추가·누락)이 있어도 거부**한다. 이후 이 복사본만 쓴다(검증 뒤 원본이 바뀌는 시간차 공격 방지) |
| OS 판별 | `/etc/os-release`로 ubuntu22(python3.10) 또는 rocky9(python3.11). 다른 OS는 거부 |
| 답변 모으기 | 질문 또는 답변 파일 + 형식 검사 (아래) |
| OS 패키지 | 번들 저장소만 사용, 네트워크 없이 (9.5) |
| PostgreSQL·DB·롤 | local이면 준비, DB와 롤 생성, `public` 스키마 CREATE 회수 (9.4) |
| 사용자·디렉터리 | `siren` 시스템 사용자, 디렉터리 (9.5) |
| 앱·가상환경 | `/opt/siren/app`, `/opt/siren/venv` (`pip --no-index`) |
| 설정 파일 | `/etc/siren/siren.env`, `install.conf` |
| 스키마 | `init_db.sh` 전체(`ALL`), 글꼴 설정, 수집 대상 등록 |
| HTTPS·nginx·rsyslog·방화벽 | 9.8, 9.10, 9.11 |
| systemd | 유닛 설치·시작 (9.6) |
| 첫 관리자 | `flask --app run create-admin` (아래) |
| 확인 | 9.14 |

#### 답변 항목 (`answers.env.example`)

| 키 | 기본값 | 의미 |
|---|---|---|
| `SIREN_DB_MODE` | `local` | `local`(이 서버에 PostgreSQL) 또는 `remote` |
| `SIREN_DB_NAME`, `SIREN_DB_APP_USER`, `SIREN_DB_OWNER` | `siren`, `siren_app`, `siren_db` | DB 이름, 앱 접속 롤, 테이블 소유자 롤 |
| `SIREN_DB_HOST`, `SIREN_DB_PORT`, `SIREN_DB_ADMIN_USER` | -, 5432, `postgres` | remote일 때만. DB·롤을 만들 수 있는 관리자 롤 |
| `SIREN_TLS_MODE` | `self` | `self`(자체 서명 생성) 또는 `file`(가진 인증서) |
| `SIREN_SERVER_NAME` | `hostname -f` | 인증서 CN과 nginx `server_name` |
| `SIREN_TLS_IPS` | 이 서버의 첫 IP | 자체 서명 인증서 SAN에 넣을 IP(쉼표 구분) |
| `SIREN_TLS_CERT`, `SIREN_TLS_KEY` | - | `file` 모드의 인증서·키 경로 |
| `SIREN_ADMIN_LOGIN`, `SIREN_ADMIN_NAME` | `admin`, `관리자` | 첫 관리자 |
| `SIREN_OPEN_FIREWALL` | `yes` | 80·443·514 방화벽 열기 |
| `SIREN_WEB_WORKERS` | `2` | gunicorn 워커 수 (9.15) |

- **답변 파일은 소스로 실행하지 않고 한 줄씩 읽는다**(`SIREN_[A-Z0-9_]+=값`만). 이름에 `PASSWORD`가 들어간 키가 있으면 **즉시 거부**한다.
- 모든 값에 형식 검사: DB·롤 이름 `^[a-z_][a-z0-9_]{0,62}$`, 호스트 이름·IP, 포트 1~65535, 관리자 아이디 `^[A-Za-z0-9._-]{3,50}$`, 워커 수 1~99. 이 값들이 SQL·명령줄·설정 파일에 들어가므로 따옴표 처리가 필요 없는 문자만 허용하는 것이다.
- 대화형이면 기본값을 보여 주며 묻는다. 답변 파일 모드에서 빠진 키는 기본값으로 채운다.

#### 비밀번호는 저장하지도 명령줄에 두지도 않는다

| 비밀번호 | 어떻게 받나 | 어디에 남나 |
|---|---|---|
| 앱 DB 롤(`siren_app`) | **사람이 정하지 않는다.** `openssl rand -hex 24`로 자동 생성 | `/etc/siren/siren.env`의 `DB_PASSWORD`뿐 (0600 root) |
| 원격 DB 관리자 | 묻기(`read -s`, 확인 입력) 또는 환경변수 `SIREN_DB_ADMIN_PASSWORD` | 셸 변수로만. 설치 끝나면 사라진다 |
| 첫 웹 관리자 | 묻기 또는 환경변수 `SIREN_ADMIN_PASSWORD` (정책은 시스템 설정의 최소 길이·조합) | DB에는 Argon2 해시로만 |

- 설치기는 시작하자마자 이 환경변수들을 셸 변수로 옮기고 `unset`한다. 자식 프로세스 환경에 남기지 않고, 필요한 명령에만 `PGPASSWORD=...`로 넘긴다.
- **명령줄에 비밀번호를 두지 않는다**(`ps`에 보이므로). SQL의 롤 비밀번호는 `psql_set` 함수가 `\set pw '...'`를 **표준 입력**으로 만들어 넘기고, 첫 관리자 비밀번호도 `printf ... | flask create-admin`처럼 표준 입력으로 준다(`setsid -w`로 제어 터미널을 떼어 getpass가 표준 입력을 읽게 한다. 환경은 `env -i`로 비우고 `siren.env`에서 필요한 키만 골라 넘긴다).
- 비밀번호 입력이 필요한데 터미널이 아니면(`[[ -t 0 ]]` 거짓) 환경변수로 달라며 중단한다.

### 9.4 DB 모드

| | `local` | `remote` |
|---|---|---|
| 서버 패키지 | 번들의 PostgreSQL을 설치(Ubuntu 14, Rocky 15) | **psql 클라이언트만** 설치 |
| 관리자 접속 | `runuser -u postgres -- psql` | `psql -h 호스트 -p 포트 -U 관리자롤` + 관리자 비밀번호 |
| 준비 | Rocky는 `postgresql-setup --initdb` 후 `pg_hba.conf`의 127.0.0.1·::1 `ident`를 **`scram-sha-256`으로** 바꿈. `postgresql` 서비스 enable·start, `pg_isready` 대기 | DB 서버 쪽 설정(`pg_hba.conf`, `listen_addresses`, 방화벽)은 **설치기가 하지 않는다** |
| 앱 접속 | 127.0.0.1:5432 TCP | 지정한 호스트·포트 |
| `STORAGE_PATH` | `/var/lib/postgresql`(ubuntu), `/var/lib/pgsql`(rocky) | `/var/lib/siren` (DB 디스크가 아님, 8장 저장 공간 한계) |

DB·롤 생성(관리자 권한, 멱등):

1. `siren_db`(소유자 롤, NOLOGIN)와 `siren_app`(LOGIN)이 없으면 만든다. `siren_app`의 비밀번호는 **매번 `ALTER ROLE ... PASSWORD`로 자동 생성한 값으로 맞춘다**.
2. 관리자가 슈퍼유저가 아니면 `GRANT siren_db TO 관리자` (`SET ROLE`로 소유자 권한을 쓰기 위해).
3. DB `siren`을 소유자 `siren_db`, UTF8로 만든다(`template0`).
4. **`REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO siren_db`.** 8.13에서 "설치 절차의 한 단계"로 미룬 것이다. 실행 뒤 `has_schema_privilege('public', 'public', 'CREATE')`가 거짓인지 **확인하고, 아니면 설치를 중단**한다(`SECURITY DEFINER` 함수 앞에 끼어들 객체를 아무나 못 만들게 하는 방어가 설치 성공의 조건이다).

스키마 적용은 `init_db.sh`를 쓴다. `SIREN_PSQL` 환경변수로 접속 명령만 바꾼다(local `runuser -u postgres -- psql`, remote `psql -h ... -U ...`. 공백으로 나눠 쓰므로 위에서 검사한 값만 들어간다). 설치는 `ALL`(`01 02 04 05 06 07 08 09 10 11 12 13 14 15 16 99`)을 `SET ROLE <소유자>` 아래 `--single-transaction`으로 적용한다. 그다음 앱 롤로 접속해:

- `system_setting`의 `report.font_path`를 번들이 알려 준 글꼴 경로(`pkgs/<os>/FONT_PATH`, 없으면 OS 기본)로 갱신한다. 글꼴 파일이 없으면 경고(PDF 보고서 생성 불가).
- 이 서버의 인증 로그를 받을 **수집 대상**(`collect_target`, IP 127.0.0.1, `AUTH`, SYSLOG, TCP 514)을 한 줄 등록한다. 이미 같은 대상이 있으면 건너뛴다(9.10).

### 9.5 파일·디렉터리·권한

| 경로 | 소유 | 모드 | 내용 |
|---|---|---|---|
| `/opt/siren` | root | 0755 | 프로그램 루트 |
| `/opt/siren/app`, `venv`, `deploy` | root | 읽기 전용(디렉터리 0755·파일 0644) | 앱, 가상환경, 번들의 deploy. **siren 사용자가 프로그램을 못 바꾼다** |
| `/opt/siren/app.prev`, `venv.prev` | root | | 업그레이드 직전 버전(한 단계만) |
| `/etc/siren` | root | 0750 | |
| `/etc/siren/siren.env` | root:root | **0600** | 설정·`DB_PASSWORD`·`SECRET_KEY`. systemd가 root로 `EnvironmentFile`을 읽어 서비스에 넘기므로 siren 사용자가 파일을 읽을 필요가 없다 |
| `/etc/siren/install.conf` | root | 0600 | 설치 때 고른 값(비밀 없음): `OS DB_MODE DB_HOST DB_PORT DB_NAME DB_APP_USER DB_OWNER DB_ADMIN_USER SERVER_NAME`. 업그레이드·제거가 읽는다 |
| `/etc/siren/tls` | root | 0700 | `siren.crt`(0644), `siren.key`(0600) |
| `/var/lib/siren` | siren:siren | 0750 | siren 홈 |
| `/var/lib/siren/uploads` | siren:siren | 0700 | 업로드 파일(웹이 쓰고 수집기가 읽고 지운다) |
| `/var/backups/siren` | root | 0700 | 업그레이드 전 `pg_dump` (`YYYYmmdd_HHMMSS.dump`) |
| `/root/siren-install.*` | root | 0700 | 설치 중 번들 복사본. 끝나면(실패해도) 지운다 |

- **`siren` 시스템 사용자**: `useradd --system`, 홈 `/var/lib/siren`, 셸 `nologin`. 웹·수집기·파서·탐지기·파티션 타이머가 이 사용자로 돈다.
- **`safe_dir`**: siren이 쓸 수 있는 디렉터리 안에서 root가 링크를 따라가지 않게, 대상이 **심볼릭 링크면 거부**하고 **없을 때만** 만든다.
- 앱 복사본에서 `tests`와 `.env`를 한 번 더 지우고, 새 트리를 `root:root`, `u=rwX,go=rX`로 맞춘 뒤 이름만 바꿔(`mv`) 교체한다.
- **`siren.env` 내용**(설치기가 생성): `SECRET_KEY`(`openssl rand -hex 32`), `FLASK_DEBUG=0`, `APP_PROFILE=prod`, `APP_HOST=127.0.0.1`, `APP_PORT=31345`, `SIREN_WEB_WORKERS`, `SESSION_COOKIE_SECURE=1`, `DB_HOST/PORT/NAME/USER/PASSWORD/OWNER`, `UPLOAD_DIR`, `UPLOAD_MAX_BYTES=52428800`, `SYSLOG_BIND=0.0.0.0`, `SYSLOG_PORT=514`, `SIREN_SYSLOG_ENABLED=1`, `REPORT_FONT_DIRS`, `STORAGE_PATH`. 바꾼 뒤에는 `systemctl restart siren-web siren-collector siren-parser siren-detector`.

### 9.6 systemd 유닛과 하드닝

| 유닛 | 실행 | 비고 |
|---|---|---|
| `siren-web` | `gunicorn --bind 127.0.0.1:${APP_PORT} --workers ${SIREN_WEB_WORKERS} --timeout 120 wsgi:app` | `WorkingDirectory=/opt/siren/app/backend` |
| `siren-collector` | `python -m collector` | **`CAP_NET_BIND_SERVICE`만** (9.9) |
| `siren-parser` | `python -m parser` | |
| `siren-detector` | `python -m detector` | 탐지·집계·보관 기간 정리(8장) |
| `siren-partitions.service` + `.timer` | psql 한 번 실행(`Type=oneshot`) | 9.7 |

공통: `User=siren`, `EnvironmentFile=/etc/siren/siren.env`, `Restart=always`(partitions 제외), `After=network-online.target postgresql.service`. 하드닝(모든 유닛 동일):

| 설정 | 효과 |
|---|---|
| `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` | 권한 상승 차단 |
| `CapabilityBoundingSet=` (비움), 수집기만 `CAP_NET_BIND_SERVICE` | 쓸 수 있는 권한이 없음 |
| `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes` | 파일 시스템 읽기 전용, 홈 차단. **쓰기는 `ReadWritePaths=/var/lib/siren/uploads`뿐**(partitions는 없음) |
| `ProtectKernelTunables/Modules/Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | 커널·시계·호스트 이름 변경 차단 |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | 소켓 종류 제한 |
| `RestrictNamespaces`, `RestrictRealtime`, `LockPersonality`, `SystemCallArchitectures=native` | |
| `UMask=0077`, `ProtectProc=invisible`, `ProcSubset=pid` | 만든 파일은 소유자만, 다른 프로세스 목록 숨김 |

`PrivateDevices`와 `MemoryDenyWriteExecute`는 일부러 **뺐다**. 자체 기록을 `/dev/log`(syslog)로 보내야 하고 확장 모듈과의 호환 문제가 있어서다(유닛 파일 주석). `systemd-analyze security siren-web`으로 노출 점수를 볼 수 있다(실행해 보지 않았다).

### 9.7 파티션 타이머와 `ensure_partitions_ahead()` (`14_ops.sql`)

로그 테이블은 월 파티션이다(8장). 다음 달 파티션이 없으면 월이 바뀔 때 INSERT가 실패하므로 **미리 만들어야 한다.** 기존 `ensure_partitions(int)`는 소유자 전용이라 앱 롤이 못 부른다. 소유자 비밀번호를 서버 설정에 두지 않으려고 14가 래퍼 함수를 연다.

```sql
CREATE OR REPLACE FUNCTION ensure_partitions_ahead() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN PERFORM public.ensure_partitions(2); END $$;
REVOKE EXECUTE ON FUNCTION ensure_partitions_ahead() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_partitions_ahead() TO :"app_role";
```

- **인자가 없고 개월 수가 2로 고정**이다. 앱 롤이 임의 범위의 파티션을 만들 수 없다. `SECURITY DEFINER`의 `search_path` 고정과 `public.` 한정은 8.12와 같은 원칙이다. `PUBLIC`에서 회수하고 앱 롤에만 `EXECUTE`를 준다.
- 14는 08(`ensure_partitions`) 다음, 99(권한) 전에 실행하며 여러 번 실행해도 안전하다(`CREATE OR REPLACE`).
- `siren-partitions.timer`: `OnCalendar=*-*-* 01:30:00`, `RandomizedDelaySec=10min`, `Persistent=true`(꺼져 있던 동안 놓친 실행은 켜질 때 한 번). 서비스는 `siren` 사용자로 `/usr/bin/psql`을 `sh -c`로 실행해 `SELECT ensure_partitions_ahead()`를 부른다. 비밀번호는 `PGPASSWORD="$$DB_PASSWORD"`(`$$`는 systemd가 아니라 sh가 펼친다)로 환경변수로만 주고 명령줄 인자에는 두지 않는다. 설치 마지막에 한 번 바로 실행하고(실패하면 경고), 이후는 타이머가 한다.

### 9.8 nginx, TLS, 보안 헤더

- **경로**: ubuntu22 `/etc/nginx/sites-available/siren.conf`(+ `sites-enabled` 링크, 기본 `default` 사이트 링크 제거), `/etc/nginx/snippets/siren-headers.conf`. rocky9 `/etc/nginx/conf.d/siren.conf`, `/etc/nginx/siren-headers.conf`. 설치기가 `siren.conf`의 `@SERVER_NAME@ @APP_PORT@ @BODY_MAX@(52m) @HEADERS@`를 채운다.
- **구성**: 80은 443으로 301. 443은 `ssl http2`, TLS 1.2·1.3, 세션 티켓 끔, `server_tokens off`, `client_max_body_size 52m`(업로드 50MB + multipart 여유). 정적 화면은 `/opt/siren/app/frontend/dist`(`/assets/`는 30일 캐시·immutable, 그 외 SPA는 `index.html` no-cache), `/api/`는 `http://127.0.0.1:31345`로 프록시(`proxy_read_timeout 120s`, `proxy_buffering off`).
- **프록시 헤더**: `Host $host`(웹 앱의 Origin 검사는 요청 출처와 Host를 비교한다), `X-Real-IP $remote_addr`, **`X-Forwarded-For $remote_addr`**(클라이언트가 보낸 값을 이어 붙이지 않고 **덮어쓴다**), `X-Forwarded-Proto $scheme`.
- **인증서**: `self`는 `openssl req -x509 -newkey rsa:3072 -sha256 -days 825`, SAN은 `DNS:<서버 이름>`, `IP:<TLS IP 목록>`, `IP:127.0.0.1`. `file`은 가진 인증서·키를 `siren.crt`(0644)·`siren.key`(0600)로 복사한다. 자체 서명이면 브라우저가 경고를 보이므로 신뢰할 CA 인증서로 바꾸는 것은 운영자 일이다(바꾸려면 `/etc/siren/tls/` 교체 후 `systemctl reload nginx`).
- **보안 헤더(`siren-headers.conf`)**: `Strict-Transport-Security: max-age=31536000`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Content-Security-Policy: default-src 'self'; script-src 'self' <해시>; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`. nginx는 `location`에 `add_header`가 하나라도 있으면 `server`의 것을 물려받지 않으므로 **`add_header`를 쓰는 모든 블록(`/assets/`, `/`)이 같은 파일을 `include`한다.**
- **CSP 스크립트 해시**: 빌드된 `index.html`에는 테마 깜빡임을 막는 **인라인 스크립트**가 있다(8장). `script-src 'self'`만으로는 막히므로 설치기가 `index.html`에서 `src`가 없는 `<script>` 내용의 `sha256`을 계산해 `@SCRIPT_HASHES@` 자리에 `'sha256-...'`로 넣는다. 해시 문자열은 정규식으로 형식 검사한다. 프런트를 새로 빌드해 인라인 스크립트가 바뀌면 해시도 바뀌므로 **업그레이드 때마다 다시 계산한다.**
- **SELinux**(Rocky, `getenforce`가 Disabled가 아닐 때): `semanage`가 있으면 포트 31345를 `http_port_t`로, `frontend/dist`를 `httpd_sys_content_t`로, `/etc/siren/tls`를 `cert_t`로 등록하고 `restorecon`한다. 없으면 `setsebool -P httpd_can_network_connect 1`과 `chcon`으로 대신한다(더 넓은 허용이고 `restorecon` 시 라벨이 풀린다는 경고를 낸다).
- 마지막에 `nginx -t`로 검사하고 `reload`(실패하면 `restart`).

### 9.9 클라이언트 IP, 514 포트

**클라이언트 IP(`backend/wsgi.py`)**: gunicorn은 127.0.0.1에만 열리고 앞단 nginx가 `X-Forwarded-For`를 `$remote_addr`로 덮어쓴다. 그래서 `ProxyFix(app.wsgi_app, x_for=1, x_proto=1)`로 **프록시 1단만 신뢰**한다. 로그인 이력·감사 이력의 클라이언트 IP가 nginx 주소(127.0.0.1)가 아니라 실제 접속자 IP가 된다. 앱 생성(`create_app`)은 `run.py` 한 곳에만 있고 `wsgi.py`는 `from run import app`으로 가져와 감쌀 뿐이다. 개발 서버는 그대로 `python run.py`다.

**514 포트**: 1024 미만 포트는 보통 root만 열 수 있다. 수집기 유닛은 root가 아니라 `siren` 사용자로 돌고, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`와 `AmbientCapabilities=CAP_NET_BIND_SERVICE`로 **이 하나의 권한만** 받는다. `SYSLOG_PORT=514`, `SYSLOG_BIND=0.0.0.0`이다. 514를 다른 프로그램(rsyslog의 `imudp/imtcp`)이 쓰고 있고 수집기가 꺼져 있으면 설치기가 경고한다. 수집기는 **수집 대상으로 등록한 서버만** 받는다(2장).

### 9.10 rsyslog 규칙 (`/etc/rsyslog.d/90-siren.conf`)

이 서버 자신의 인증 로그(`auth`/`authpriv`)를 수집기(127.0.0.1:514/TCP)로 보내 SIEM이 자기 서버도 감시하게 한다. 수집기가 꺼져 있어도 디스크 큐(`siren_fwd`, 최대 512MB, `saveOnShutdown`, 무한 재시도)에 쌓아 두었다가 다시 보낸다. 수집 대상은 9.4에서 자동 등록한다.

보내는 조건: `$fromhost-ip == "127.0.0.1"` **그리고** `$programname != "siren"` **그리고** facility가 auth/authpriv.

- **`$fromhost-ip == 127.0.0.1`**: rsyslog가 원격 수신을 켜고 있어도 **다른 호스트가 보낸 줄을 "이 서버의 로그"로 수집기에 넘기지 않는다.** 원격 서버는 수집 대상으로 따로 등록해 수집기에 직접 보낸다.
- **`$programname != "siren"`**: SIEM 자체 이벤트는 syslog가 아니라 **파서가 DB(`login_history`, `admin_audit_log`)에서 직접 만든다**(3.9). 로컬 사용자가 `logger -t siren`으로 SIEM 이벤트를 위조하지 못하게 이 이름의 줄은 보내지 않는다.

설치기는 `rsyslogd -N1`로 문법을 검사하고(실패 시 경고) `rsyslog`를 재시작한다.

### 9.11 방화벽

`SIREN_OPEN_FIREWALL=yes`(기본)이고 **켜진 방화벽이 있을 때만** 연다(처음 설치 때만, 업그레이드는 건드리지 않는다).

- ufw(`Status: active`): `80/tcp 443/tcp 514/tcp 514/udp`
- firewalld(실행 중): `http`, `https`, `514/tcp`, `514/udp` (`--permanent` 후 `--reload`)
- 둘 다 아니면 "켜진 방화벽 없음"으로 건너뜀

514를 모든 곳에 여는 것이 부담이면 `no`로 하고 직접 송신 서버 주소만 허용한다. **gunicorn 포트(31345)는 127.0.0.1에만 열려** 방화벽에서 열 필요가 없다. 제거(`uninstall.sh`)는 방화벽 규칙을 되돌리지 않는다.

### 9.12 업그레이드

```
root@server:~/siren-0.124-ubuntu22# ./install.sh --upgrade
```

새 번들을 풀고 그 안의 `install.sh --upgrade`를 실행한다. `/etc/siren/install.conf`가 없으면 거부한다. 처음 설치 때 남긴 값을 읽고 **형식을 다시 검사**하며, 앱 DB 비밀번호는 `siren.env`에서 읽는다. 질문은 원격 DB 관리자 비밀번호뿐이다(local은 `runuser`로 postgres).

1. 번들 검증(9.3)과 패키지 설치(새 의존성이 있을 수 있어 매번 한다)
2. **서비스 중지**(`siren-partitions.timer`와 네 서비스)
3. **DB 백업**: 관리자 권한 `pg_dump -Fc` → `/var/backups/siren/<시각>.dump`. 실패하면 파일을 지우고 **서비스를 다시 시작한 뒤 중단**한다.
4. **프로그램 교체**: 새 `app.new`·`venv.new`를 만들고(`pip --no-index`) 이전 것을 `app.prev`·`venv.prev`로 옮긴 뒤 교체한다. `deploy`도 새것으로 바꾼다.
5. **SQL 재적용**: `init_db.sh <DB> --rerun` → `RERUN=(06 07 08 09 10 11 12 13 14 15 16 99)`. **01·02·04·05는 `CREATE TABLE`이라 처음 설치 때만** 적용한다. 따라서 이 파일들이 만든 테이블을 바꾸는 변경은 **새 번호의 멱등 SQL 파일**로 추가하고 `ALL`과 `RERUN`에 넣어야 한다(01·02·04·05는 수정해도 업그레이드에 반영되지 않는다).
6. nginx(CSP 해시 재계산)·rsyslog 설정과 systemd 유닛을 다시 설치하고 서비스를 **시작**한다. 인증서·방화벽·`siren.env`·글꼴 설정·수집 대상·첫 관리자는 **건드리지 않는다.**
7. 설치 확인(9.14).

**실패하면**: 프로그램을 교체한 뒤 서비스를 시작하기 전까지 오류가 나면 `app.prev`·`venv.prev`를 되돌리고 서비스를 다시 시작한다. 이때 **DB는 되돌리지 않는다**(SQL이 일부 적용됐을 수 있다). 복원은 백업으로 수동으로 한다.

```
root@server:~# systemctl stop siren-web siren-collector siren-parser siren-detector siren-partitions.timer
root@server:~# runuser -u postgres -- pg_restore --clean --if-exists -d siren /var/backups/siren/<시각>.dump     # local 예시. 먼저 복원 연습을 해 보라
```

`--upgrade`는 새 `siren.env` 키를 **추가하지 않는다**(새 버전이 새 환경변수를 요구하면 직접 추가). 백업 파일은 자동으로 지워지지 않으므로 오래된 것은 운영자가 정리한다.

### 9.13 제거 (`/opt/siren/deploy/uninstall.sh`)

| 명령 | 지우는 것 | 남기는 것 |
|---|---|---|
| `uninstall.sh` | 서비스·타이머 등록 해제와 유닛 파일, nginx·rsyslog 설정, SELinux 정책 항목, `/opt/siren` 전체 | DB·롤, `/etc/siren`, `/var/lib/siren`, `/var/backups/siren`, 사용자 `siren`, OS 패키지, 방화벽 규칙. 다시 설치하면 이어서 쓴다 |
| `uninstall.sh --purge` | 위 + **DB·앱 롤·소유자 롤, `/etc/siren`(설정·인증서), `/var/lib/siren`(업로드), `/var/backups/siren`(DB 백업), 사용자·그룹 `siren`** | OS 패키지(PostgreSQL·nginx 등), 방화벽 규칙 |

`--purge`는 **터미널에서만** 실행되고, 지울 목록을 보여 준 뒤 **DB 이름을 그대로 입력**해야 진행한다(되돌릴 수 없다). DB 삭제는 접속 중인 세션을 끊고 `DROP DATABASE`, `DROP ROLE`을 한다. 원격 DB면 관리자 비밀번호를 묻거나 `SIREN_DB_ADMIN_PASSWORD`를 읽는다. 삭제에 실패하면 경고하고 직접 지우라고 안내한다. **백업 디렉터리까지 지우므로** 필요한 백업은 먼저 옮긴다.

### 9.14 설치 확인

설치와 업그레이드 끝에 자동으로 확인하고, 하나라도 실패하면 종료 코드가 1이다(설치 자체는 되어 있다).

1. `siren-web siren-collector siren-parser siren-detector nginx rsyslog`가 `active`인가
2. `curl -k https://127.0.0.1/api/health`의 응답에 `"ok"`가 있는가
3. **`logger -p authpriv.notice -t siren-install <토큰>`으로 시험 로그를 보내고, 20초 안에 `raw_log`에 그 토큰이 들어왔는가.** rsyslog 규칙 → 수집기 → DB가 이어지는 것을 끝에서 끝까지 본다.

마지막에 웹 주소, Syslog 포트, DB, 설정·인증서·백업 위치, 로그 보는 명령(`journalctl -u siren-web -u siren-collector -u siren-parser -u siren-detector`)을 출력한다.

**Python 3.11과 ReDoS 검사(`services/rules.py`)**: rocky9는 Python 3.11이라 정규식에 **원자 그룹 `(?>...)`** 이 생겼다(3.10은 문법 오류). 5.9의 검사는 `sre_parse` 트리를 걸어 중첩 반복을 찾는데, 원자 그룹(`ATOMIC_GROUP`)은 값 자체가 하위 패턴이라 들여다보지 않으면 `(?>(a+)+b)`를 놓친다. `_children`과 `_ambiguous_branch`가 원자 그룹을 하위 패턴으로 따라가게 했고, 자가 확인(`python -m services.rules`)에 `(?>(a+)+b)`, `((?>a|a))*`를 3.11 이상에서 추가했다(`hasattr`로 3.10은 건너뜀).

### 9.15 알려진 한계와 확인하지 못한 것

#### 알려진 한계 (부록 C.9에도 모았다)

1. **로컬 syslog 위조**: 이 서버의 로컬 사용자는 누구나 `logger`나 127.0.0.1:514로 가짜 인증 로그를 보낼 수 있다. rsyslog 규칙은 원격에서 온 줄과 `siren` 이름의 줄은 막지만 로컬 사용자 자체는 막지 못한다. **SIEM 서버에는 관리자만 로그인하게 한다.**
2. **웹 워커가 여러 개면(`SIREN_WEB_WORKERS` 기본 2) 프로세스 메모리 상태가 워커마다 따로다**: 가짜 잠금, 비밀번호 변경 오입력 카운터, 동시 실행 상한(대시보드·보고서), 화면 캐시(부록 C.0). 동시 상한은 워커 수만큼 늘고, 오입력·잠금 카운터는 워커마다 센다. 엄격히 하려면 워커를 1로 하거나 DB·공유 저장소로 옮긴다. 수집기·파서·탐지기는 프로세스 하나로 돈다(수집기는 같은 포트를 열므로 여러 개 불가).
3. **DB 서버의 `log_statement`가 `all`(또는 `ddl`)이면** 설치 때 실행하는 `ALTER ROLE ... PASSWORD '...'`가 **서버 로그에 앱 롤 비밀번호를 평문으로 남길 수 있다.** 명령줄에는 없지만 SQL 문 자체가 기록되기 때문이다. 설치 동안만 `log_statement`를 `none`으로 하거나 설치 뒤 로그를 정리하고 비밀번호를 바꾼다. remote DB는 DB 관리자의 설정이다.
4. 업그레이드 실패 때 롤백은 **프로그램만**이다. DB는 백업에서 수동 복원이고, nginx·rsyslog·systemd 설정은 되돌리지 않는다(새 `deploy/` 기준으로 이미 교체됨). 서비스를 시작한 뒤 확인 단계에서 실패해도 자동으로 되돌리지 않는다.
5. 업그레이드는 `siren.env`·인증서·방화벽을 바꾸지 않는다. 앱 롤 비밀번호·`SECRET_KEY`·인증서 교체는 수동이다.
6. wheel 고정 목록은 `이름==버전`이며 pip의 해시 검증(`--require-hashes`)을 쓰지 않는다. 무결성은 `SHA256SUMS`와 별도 경로 해시가 담당한다. 번들 `MANIFEST`는 기록용이다.
7. 빌드 VM 한 대에서 OS 하나만 만든다(빌드 스크립트는 rocky9를 Rocky·RHEL·Alma 9에서 허용하지만 설치기는 Rocky 9(`ID=rocky`)만 받는다). 패키지는 빌드 시점의 최신 버전이라 번들을 다시 만들면 달라질 수 있다.
8. 자체 서명 인증서는 825일이다. 만료 알림은 없다.

#### 확인하지 못한 것

이 장은 코드를 읽고 쓴 것이다. 개발 VM(Ubuntu)에서 아래를 실행해 본 결과는 없다. 하나씩 확인해 결과를 이 절에 적는다.

- 깨끗한 Ubuntu 22.04·Rocky 9 VM에서 번들 **빌드**(특히 Rocky의 `dnf download --alldeps`, `rpm -K`, 모듈 스트림) → 오프라인 **설치**(처음부터 끝까지)
- Rocky의 `postgresql-setup --initdb`·`pg_hba.conf` 수정, SELinux enforcing에서의 nginx 프록시·정적 파일 라벨, firewalld
- remote DB 모드(비슈퍼유저 관리자 포함), 자체 서명 아닌 인증서(`file`) 모드
- `--upgrade`(백업·교체·`--rerun`·실패 롤백), `uninstall.sh`와 `--purge`
- 브라우저에서 CSP가 막는 것이 없는지(인라인 스크립트 해시), `ProxyFix`로 로그인 이력의 IP가 실제 접속자 IP인지
- 파티션 타이머가 월이 바뀌기 전에 다음 달 파티션을 만드는지, 하드닝 옵션이 각 배포판의 systemd 버전에서 모두 받아들여지는지
- 웹 워커 2개일 때 위 한계 2의 실제 동작

### 9.16 IDS(Suricata) 경보 연동 (`15_suricata.sql`)

경계에 둔 IDS 센서(Suricata)의 경보를 SIEM이 받아 정규화·탐지한다. **Python 코드는 바꾸지 않았다.** 파싱 규칙·이벤트 유형·탐지 규칙은 DB 데이터이므로 멱등 SQL 파일 하나(15)로 넣고 `ALL`·`RERUN`에 추가했다. 파서·탐지기는 규칙을 주기적으로 다시 읽으므로(`parse.rule_refresh_sec` 30초) 적용 뒤 재시작이 필요 없다.

**구성(망분리)**: 센서는 감시 인터페이스(IP 없음, 무차별 모드)로 트래픽을 보고, 경보는 **관리 인터페이스로 센서 → SIEM 한 방향(push)** 으로만 보낸다. SIEM이 센서에 접속(pull)하지 않으므로 경계 장비에 열린 포트가 없고, 일방향 전송 장비와도 맞는다. 방화벽은 `센서 → SIEM:514/TCP` 하나만 허용한다.

```
[공격망] 공격자 ──▶ 보호 대상(HOME_NET)
              │ 미러링(무차별 모드, IP 없음)
        [Suricata 센서] ── 관리망, syslog TCP 한 방향 ──▶ [SIEM 수집기 514]
```

**센서 설정**

1. `/etc/suricata/suricata.yaml`: `af-packet`의 `interface`를 감시 인터페이스로, `HOME_NET`을 보호 대상으로, `default-rule-path`를 `suricata-update`가 받는 `/var/lib/suricata/rules`로 둔다. 경보 출력은 `outputs`의 `- syslog:`(경보 한 줄)를 `enabled: yes`, `facility: local5`로 켠다. **`eve.json`(JSON)은 쓰지 않는다**: 파서는 정규식과 `key=value`만 풀고 JSON은 풀지 않는다.
2. `/etc/rsyslog.d/60-ids-siren.conf`: `local5.* action(type="omfwd" target="<SIEM 관리망 IP>" port="514" protocol="tcp" queue.type="LinkedList" queue.filename="siren_fwd" queue.saveOnShutdown="on" action.resumeRetryCount="-1")`. 디스크 큐로 SIEM이 잠시 꺼져도 잃지 않는다.
3. SIEM 웹 **수집 대상**에 센서의 **관리망 IP**(syslog를 보내는 출발지 IP)를 SYSLOG/TCP/514로 등록한다. 미등록 IP의 TCP 연결은 받자마자 끊는다(2장 `TcpServer._admit`).

**파싱 규칙 `Suricata 경보`**(priority 90, program `suricata`, category `IDS_ALERT`, 로그 유형 NETWORK). 받는 줄:

```
suricata[13478]: [1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.99.1:56037 -> 192.168.99.20:22
```

| 그룹 | 저장 위치 | 비고 |
|---|---|---|
| `src_ip`·`dst_ip`·`dst_port` | `source_ip`·`dest_ip`·`dest_port` | 포트 없는 경보(ICMP 등)는 `dest_port` NULL. IPv6는 마지막 `:숫자`를 포트로 본다 |
| `gid`·`sid`·`rev`·`signature`·`classification`·`ids_priority`·`proto`·`src_port` | `extra` | `[Classification: …]`이 없는 경보도 받는다 |

형식이 다른 `suricata` 줄(시작 메시지 등)은 match가 안 맞아 `Syslog 기본`(`syslog_generic`)이 받는다. 경보 모양(`[gid:sid:rev] `로 시작)인데 나머지가 맞지 않으면 `MISSING_FIELD`로 실패해 파싱 오류 화면에 남는다.

**탐지 규칙**(같은 이름이 있으면 넣지 않음 = 화면에서 바꾼 값 유지)

| 이름 | 방식 | 조건 | 등급 | 억제 |
|---|---|---|---|---|
| IDS 고위험 경보 | CONDITION | `extra.ids_priority` ∈ {`1`, `2`} | HIGH | 300초 |
| IDS 경보 반복 | THRESHOLD | 출발지 IP별 300초 안에 10회 | CRITICAL | 600초 |

Suricata `Priority`는 1이 가장 높다. 3(정보성)은 이벤트로만 남고 반복 규칙에만 센다.

**다른 IDS·보안 장비를 붙일 때**: 로그 형식이 다르면 같은 방식으로 새 번호의 멱등 SQL 파일에 이벤트 유형·파싱 규칙(필요하면 탐지 규칙)을 넣는다. 1.2부터는 웹(로그 조회 › 변환 결과 › 파싱 규칙)에서도 추가·시험할 수 있다(3.4). Snort 3 `alert_syslog`는 줄 모양이 비슷하지만 이 규칙의 program은 `suricata`뿐이라 맞추지 않았다.

**검증(2026-12-11)**: 개발 VM 구성(공격망 호스트 전용 #1, 센서 ips_test, SIEM siren_vm)에서 공격망 호스트 → 보호 대상 SSH 반복 접속에 Suricata 6.0.4가 `ET SCAN Potential SSH Scan`(sid 2001219)을 냈고, rsyslog가 TCP로 SIEM 514에 연결을 유지했다(등록된 IP라 끊기지 않음). 실제 경보 3줄과 ICMP·IPv6·다른 program·깨진 줄을 `parser.engine`에 넣어 위 표대로 나뉘는 것을 확인했다(`tests/test_parse_suricata.py`와 같은 내용). `pytest`(`siren_test`)와 15를 적용한 DB에서 탐지 규칙이 위협 이벤트를 만드는지는 아직 확인하지 못했다.

### 9.17 방화벽(OPNsense · pfSense) 차단 로그 연동 (`16_opnsense.sql`)

9.16과 같은 방식이다. **Python 코드는 바꾸지 않았다.** 파싱 규칙 2개와 탐지 규칙 2개를 멱등 SQL 16에 넣고 `ALL`·`RERUN`에 추가했다. 이벤트 유형은 08의 `fw_blocked`(방화벽 차단)를 그대로 쓴다.

**구성**: 방화벽의 관리 인터페이스에서 **방화벽 → SIEM 514/TCP 한 방향(push)** 으로 보낸다. SIEM은 방화벽에 접속하지 않는다.

1. OPNsense **System › Settings › Logging › Remote**에서 대상을 추가한다: Transport `TCP(4)`, Applications `filter`(방화벽 로그), Hostname은 SIEM 관리망 IP, Port 514. RFC5424 옵션은 켜도 꺼도 된다(헤더는 둘 다 읽는다, 3장 `HEADERS`). pfSense는 Status › System Logs › Settings › Remote Logging.
2. 차단 로그를 남기려면 방화벽 규칙의 **Log** 옵션을 켠다(기본 차단 규칙은 Firewall › Settings › Advanced의 "Log packets matched from the default block rules").
3. SIEM 웹 **수집 대상**에 방화벽의 **관리망 IP**(syslog를 보내는 출발지 IP)를 SYSLOG/TCP/514로 등록한다.

**파싱 규칙**(program `filterlog`, category `NETWORK_FW`, 로그 유형 NETWORK). `filterlog`는 쉼표로 나눈 CSV다. 받는 줄:

```
filterlog[4321]: 96,,,fae559338f65e11c53669fc3642c93c2,vtnet0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.0.0.66,172.16.10.10,51234,22,0,S,1234567890,,64240,,mss
filterlog[4321]: 97,,,fae5…,vtnet0,match,block,in,6,0x00,0x00000,64,tcp,6,40,2001:db8::66,2001:db8:1::10,51234,443,0,S,1,,64800,,
```

| 규칙 | priority | 맞추는 줄 | 
|---|---|---|
| OPNsense 방화벽 차단 (IPv4) | 91 | 동작 `block`·`reject`, IP 버전 4 |
| OPNsense 방화벽 차단 (IPv6) | 92 | 동작 `block`·`reject`, IP 버전 6 |

| 그룹 | 저장 위치 | 비고 |
|---|---|---|
| `src_ip`·`dst_ip`·`dst_port` | `source_ip`·`dest_ip`·`dest_port` | ICMP 등 포트 자리에 단어가 오는 줄은 `dest_port` NULL |
| `rule_no`·`sub_rule`·`rule_label`(규칙 식별자, 32자리 hex)·`in_if`·`reason`·`fw_action`·`direction`·`proto`·`src_port` | `extra` | |

통과(`pass`) 줄은 match가 맞지 않아 `syslog_generic` 이벤트로 저장된다(`fw_blocked`와 방화벽 탐지 규칙에는 들어가지 않는다). 통과 로그가 많으면 방화벽 규칙의 Log 옵션으로 줄인다. 차단 줄 모양인데 나머지가 맞지 않으면 `MISSING_FIELD`. 한계: 포트는 dst 뒤의 두 숫자로 판단하므로, 그 자리에 숫자 두 개가 오는 드문 프로토콜은 포트로 잘못 읽을 수 있다.

**탐지 규칙**(같은 이름이 있으면 넣지 않음)

| 이름 | 방식 | 조건 | 등급 | 억제 | ATT&CK |
|---|---|---|---|---|---|
| 방화벽 차단 반복 | THRESHOLD | `fw_blocked`, 출발지 IP별 60초 안에 30회 초과 | MEDIUM | 600초 | T1046 |
| 관리 포트 접근 차단 | CONDITION | `fw_blocked` 이고 `dest_port` ∈ {22, 23, 445, 1433, 3306, 3389, 5432} | MEDIUM | 600초 | T1021 |

인터넷에 붙은 외부 방화벽은 차단이 늘 많으므로, 운영하면서 웹 **위협 탐지 규칙**에서 임계 횟수를 올리거나 **예외**(`source_ip`에 CIDR)를 넣어 조정한다.

**검증(2026-12-14)**: IPv4 TCP·UDP 거부·ICMP, IPv6, RFC5424 헤더, `pass` 줄, 다른 program, 깨진 줄을 `parser.engine`에 넣어 위 표대로 나뉘는 것을 확인했다(`tests/test_parse_opnsense.py`와 같은 내용). 실제 OPNsense에서 받은 줄과 16을 적용한 DB의 탐지는 아직 확인하지 못했다.

---

## 부록 A 설정값 목록

원칙은 0.3. "반영"은 값을 바꾼 뒤 적용되는 시점이다(캐시 = `SETTINGS_CACHE_SEC`, 기본 60초, 프로세스마다 따로).

### A.1 system_setting (DB, 화면에서 변경)

13부터 모든 키에 **검증 메타데이터** 열이 있다(보관 기간 단축은 유예 뒤 적용, 8.4.2. 서로 맞아야 하는 키 쌍은 8.3의 표): `value_type`(`int`/`bool`/`string`/`enum`/`time`/`json`), `min_value`·`max_value`, `enum_values`, `editable`, `category`(8.3). **"화면 편집" 열**은 8장의 고급 설정 표에서 바꿀 수 있는지와 범위다(`O`는 ADMIN이 바꿀 수 있고 서버가 범위를 검증, `X`는 읽기 전용). 메타데이터가 없으면 바꿀 수 없다.

시드: `06_system_setting.sql`, `07_collect.sql`, `08_parse.sql`(`parse.regex_timeout_ms` 포함), `09_detect.sql`, `10_analysis.sql`, `11_dashboard.sql`, `12_report.sql`, `13_settings.sql`(검증 메타데이터와 새 설정).

| 영역 | 키 | 기본값 | 쓰임 | 반영 | 화면 편집 |
|---|---|---|---|---|---|
| 인증 | `auth.session_idle_min` | 30 | 유휴 만료(분, 슬라이딩) | 캐시 후 다음 활동부터 | O (5 ~ 480) |
| 인증 | `auth.session_absolute_hours` | 12 | 절대 만료(시간). 명세 외 추가 | 캐시 후. 매 요청 직접 검사하므로 기존 세션에도 적용 | O (1 ~ 72) |
| 인증 | `auth.lock_fail_count` | 5 | 로그인 연속 실패 허용 횟수. 비밀번호 변경 오입력 한도 겸용 | 캐시 후 | O (3 ~ 20) |
| 인증 | `auth.lock_minutes` | 15 | 잠금 시간(분) | 캐시 후(이미 걸린 잠금은 그대로) | O (5 ~ 1,440) |
| 인증 | `auth.password_min_length` | 10 | 비밀번호 최소 길이 | 캐시 후 | O (8 ~ 64) |
| 인증 | `auth.password_max_length` | 128 | 비밀번호 최대 길이, 해시 입력 절단 길이 | 캐시 후 | O (64 ~ 1,024) |
| UI | `ui.session_refresh_sec` | 60 | 화면의 `/auth/me` 호출 주기(초) | 화면 새로고침 후 | O (10 ~ 3,600) |
| UI | `ui.alert_poll_sec` | 30 | 경보 건수·수집기 상태 갱신 주기(초) | 화면 새로고침 후 | O (5 ~ 3,600) |
| UI | `ui.notice_redirect_ms` | 1500 | 안내 후 이동 지연(밀리초) | 화면 새로고침 후 | O (0 ~ 10,000) |
| UI | `ui.raw_search_max_days` | 7 | 원본·이벤트·결과 조회 최대 기간(일) | 캐시 후 | O (1 ~ 90) |
| 수집 | `collect.syslog_default_port` | 514 | Syslog 대상 포트 기본값(안내용) | 캐시 후 | O (1 ~ 65,535) |
| 수집 | `collect.syslog_job_window_min` | 60 | Syslog 이력 구간(분, 1~1440) | 현재 구간 종료 후 | O (1 ~ 1,440) |
| 수집 | `collect.dedup_window_min` | 10 | 중복 판단 범위(분). 업로드·REST만(Syslog는 적용 안 함) | 캐시 후 | O (1 ~ 1,440) |
| 수집 | `collect.target_refresh_sec` | 10 | 수집기가 대상 목록·REST 일정을 다시 읽는 주기(초) | 캐시 후 | O (1 ~ 300) |
| 수집 | `collect.heartbeat_sec` | 10 | 수집기 상태 갱신 주기(초) | 캐시 후 | X (읽기 전용) |
| 수집 | `collect.heartbeat_stale_sec` | 30 | 이 시간 넘게 신호 없으면 "중지"(웹이 판단) | 캐시 후 | O (20 ~ 600) |
| 파싱 | `parse.default_timezone` | `"Asia/Seoul"` | 시간대 없는 로그 시각의 시간대(IANA 이름) | 캐시 후 | X (읽기 전용) |
| 파싱 | `parse.clock_skew_warn_sec` | 300 | 발생-수신 시각 차이가 넘으면 `extra.time_skew_sec` 기록하고 `event_time`을 수신 시각으로 바꿈(업로드 제외, `claimed_time`에 원문 시각) | 캐시 후 | O (0 ~ 3,600) |
| 파싱 | `parse.rule_refresh_sec` | 30 | 파서가 규칙을 다시 읽는 주기(초) | 해당 주기 후 | O (1 ~ 3,600) |
| 파싱 | `parse.heartbeat_sec` | 10 | 파서 상태 갱신 주기(초) | 캐시 후 | X (읽기 전용) |
| 파싱 | `parse.regex_timeout_ms` | 100 | 파싱 규칙 정규식 1회 실행 시간 상한(ms). program·match가 넘으면 그 규칙 불일치, 필드 추출이 넘으면 `REGEX_TIMEOUT` 실패 | 파서 기동 때(재시작) | O (10 ~ 10,000) |
| 파싱 | `parse.heartbeat_stale_sec` | 30 | 이 시간 넘게 신호 없으면 "중지" | 캐시 후 | O (20 ~ 600) |
| 파싱 | `parse.retry_max_rows` | 10000 | 재파싱 1회 최대 건수 | 캐시 후 | O (1 ~ 100,000) |
| 파싱 | `parse.repeat_expand_max` | 10 | `message repeated N times`를 펼칠 최대 이벤트 수(넘으면 `extra.repeat_truncated`) | 캐시 후 | O (1 ~ 1,000) |
| 파싱 | `parse.self_target_name` | `"SIEM 자체 기록"` | 자체 이벤트용 내부 수집 대상 이름(없으면 파서가 만듦, 화면에서 숨김) | 캐시 후 | X (읽기 전용) |
| 파싱 | `parse.self_watch_lag_sec` | 5 | DB 감시: `created_at`이 이 초 지난 행만 읽음(커밋 순서와 ID 순서 차이로 인한 누락 방지) | 캐시 후 | O (0 ~ 600) |
| 대시보드(영역 6) | `dashboard.refresh_sec` | 30 | 대시보드 자동 새로 고침 주기(초). `refresh_min_sec`보다 작으면 최소값 사용 | 화면 새로 고침 후 | O (10 ~ 3,600) |
| 대시보드(영역 6) | `dashboard.refresh_min_sec` | 10 | 자동 새로 고침 최소 주기(초) | 화면 새로 고침 후 | O (5 ~ 300) |
| 대시보드(영역 6) | `dashboard.stat_backfill_hours` | 9600 | 시간별 집계를 거슬러 올라가 채우는 최대 시간(시간). 기본 400일 = 로그 보관 기간 전체. 가장 오래된 원본보다 앞 시각은 만들지 않는다. 그보다 오래된 시각은 집계 없이 원본에서 셈. 11은 값이 예전 기본값(168)일 때만 9600으로 바꾼다(관리자가 바꾼 값은 유지) | 캐시 후(탐지기 회차마다) | O (24 ~ 87,600) |
| 대시보드(영역 6) | `dashboard.stat_lag_sec` | 120 | 정각이 지나고 이 초가 지난 뒤 직전 시각을 집계(늦게 커밋되는 이벤트 포함) | 캐시 후 | O (0 ~ 3,600) |
| 대시보드(영역 6) | `dashboard.stat_timeout_ms` | 5000 | 시간별 집계 쿼리 1건 시간 상한(ms). 넘으면 이번 회차를 건너뛰고 다음에 다시 | 캐시 후 | O (100 ~ 600,000) |
| 대시보드(영역 6) | `dashboard.stat_hours_per_tick` | 2 | 탐지기 1회차에 집계하는 최대 시각 수(최신 시각 우선, 백필은 다음 회차에 이어서) | 캐시 후 | O (1 ~ 100) |
| 대시보드(영역 6) | `dashboard.stat_tick_budget_ms` | 3000 | 탐지기 1회차의 집계 시간 예산(ms). 넘으면 남은 시각은 다음 회차에 | 캐시 후 | O (100 ~ 60,000) |
| 대시보드(영역 6) | `dashboard.stat_max_failures` | 3 | 한 시각 집계가 이 횟수만큼 실패하면 더 시도하지 않고 원본에서 셈(ERROR 로그, rebuild로 다시) | 캐시 후 | O (1 ~ 20) |
| 대시보드(영역 6) | `dashboard.stat_retry_sec` | 60 | 집계 실패 뒤 다시 시도까지 기본 대기(초). 실패할 때마다 2배(`× 2^(실패 횟수 − 1)`) | 캐시 후 | O (1 ~ 86,400) |
| 대시보드(영역 6) | `dashboard.stat_dirty_margin_sec` | 600 | 늦게 저장된 이벤트를 찾을 때 워터마크 앞으로 겹쳐 보는 시간(초). 커밋 지연 대비 | 캐시 후 | O (0 ~ 86,400) |
| 대시보드(영역 6) | `dashboard.stat_lock_key` | 5200618 | 집계·다시 집계 중복 실행 방지용 advisory lock 키(정수, `detect.advisory_lock_key`와 다르게) | 캐시 후 | X (읽기 전용) |
| 대시보드(영역 6) | `dashboard.rebuild_max_days` | 31 | `dashboard-rebuild` 한 번의 최대 범위(일) | 캐시 후 | O (1 ~ 400) |
| 대시보드(영역 6) | `dashboard.cache_sec` | 10 | 대시보드 결과 캐시 시간(초). (기간, 계정 가림 여부)별로 프로세스 안에서 공유 | 캐시 후 | O (0 ~ 300) |
| 대시보드(영역 6) | `dashboard.max_concurrent` | 4 | 대시보드 동시 계산 최대 수(프로세스당). 넘으면 429 | 캐시 후 | O (1 ~ 32) |
| 대시보드(영역 6) | `dashboard.recent_limit` | 10 | 최근 위협·최근 경보 표시 건수 | 캐시 후 | O (1 ~ 100) |
| 대시보드(영역 6) | `dashboard.top_limit` | 5 | 공격 유형·공격 IP 상위 건수 | 캐시 후 | O (1 ~ 50) |
| 보고서(영역 7) | `report.font_path` | `"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"` | PDF 보고서 한글 글꼴 파일(TTF·OTF·TTC). **`.env`의 `REPORT_FONT_DIRS` 아래**, 확장자 `.ttf`/`.otf`/`.ttc`, `report.font_max_bytes` 이하여야 한다. 문제가 있으면 PDF 생성이 500(경로는 서버 로그에만) | 캐시 후(요청마다 읽음) | X (읽기 전용) |
| 보고서(영역 7) | `report.font_index` | 1 | `report.font_path`가 TTC(글꼴 모음)일 때 쓸 면 번호. Noto Sans CJK는 1 = 한국어 | 캐시 후 | X (읽기 전용) |
| 보고서(영역 7) | `report.top_limit` | 10 | 보고서 공격 IP 상위 건수 | 캐시 후 | O (1 ~ 100) |
| 보고서(영역 7) | `report.max_concurrent` | 2 | 보고서 **생성·다시 내려받기** 동시 최대 수(프로세스당). 사용자당은 1건. 넘으면 429 | 캐시 후 | O (1 ~ 16) |
| 보고서(영역 7) | `report.preview_max_concurrent` | 2 | 보고서 **미리 보기** 동시 계산 최대 수(프로세스당, 생성과 별도). 사용자당은 1건. 넘으면 429 | 캐시 후 | O (1 ~ 16) |
| 보고서(영역 7) | `report.preview_cache_sec` | 10 | 같은 조건 미리 보기 결과 캐시 시간(초) | 캐시 후 | O (0 ~ 300) |
| 보고서(영역 7) | `report.max_live_hours` | 48 | 집계가 없어 원본에서 셀 시간이 이보다 많으면 503("집계가 따라잡는 중"). 미리 보기·생성·다시 내려받기 공통 | 캐시 후 | O (2 ~ 100,000) |
| 보고서(영역 7) | `report.font_max_bytes` | 52428800 | 글꼴 파일 최대 크기(byte, 50MB) | 캐시 후 | O (1,048,576 ~ 209,715,200) |
| 보고서(영역 7) | `report.timeout_ms` | 30000 | 보고서 **1건 전체**(미리 보기·생성·다시 내려받기)의 쿼리 시간 예산(ms). 쿼리마다 남은 시간을 건다. 소진하면 503 | 캐시 후 | O (1,000 ~ 600,000) |
| 보고서(영역 7) | `report.max_rows` | 1000 | 목록형 항목(수집 대상·공격 유형)의 최대 행 수 | 캐시 후 | O (10 ~ 100,000) |
| 보관(영역 8) | `log.retention_days` | 90 | 원본 로그 보관 기간(일). 최소 7일(코드로도 보장). 이보다 오래된 월 파티션을 정리가 `DROP`(8.4) | 캐시 후(다음 정리부터) | O (7 ~ 3,650) |
| 보관(영역 8) | `log.purge_time` | `"03:00"` | 보관 기간 정리를 하루 한 번 시작하는 시각(KST, HH:MM) | 캐시 후 | O (HH:MM) |
| 보관(영역 8) | `log.purge_lock_key` | 5200719 | 보관 기간 정리 중복 실행 방지용 advisory lock 키(정수, 다른 잠금 키와 다르게) | 캐시 후 | X (읽기 전용) |
| 보관(영역 8) | `log.purge_timeout_ms` | 300000 | 보관 기간 정리 쿼리 1건 시간 상한(ms). 13은 예전 기본값 600000을 300000으로 맞춘다 | 캐시 후 | O (10,000 ~ 300,000) |
| 보관(영역 8) | `log.purge_lock_timeout_ms` | 5000 | 정리가 파티션 하나를 지울 때 테이블 잠금 대기 상한(ms). 넘으면 건너뛰고 나중에 다시 | 캐시 후 | O (100 ~ 60,000) |
| 보관(영역 8) | `log.purge_batch_rows` | 10000 | DEFAULT 파티션에서 한 트랜잭션에 지우는 최대 행 수 | 캐시 후 | O (100 ~ 1,000,000) |
| 보관(영역 8) | `log.purge_retry_min` | 10 | 정리가 덜 끝났을 때 다시 시도까지 대기(분) | 캐시 후 | O (1 ~ 1,440) |
| 보관(영역 8) | `log.purge_max_attempts` | 6 | 하루에 정리를 시도하는 최대 횟수(다 못 끝내면 다음 날) | 캐시 후 | O (1 ~ 48) |
| 보관(영역 8) | `log.retention_reduce_delay_days` | 7 | 보관 기간(과 이 값 자체)을 줄이면 이 일수가 지난 뒤 적용. 그 전에 취소 가능. 늘리기는 바로 | 캐시 후 | O (1 ~ 90) |
| 경보 정책(영역 8) | `alert.threshold_count_max` | 10000 | 경보 정책 `THRESHOLD`의 건수 최대값 | 캐시 후 | O (1 ~ 1,000,000) |
| 경보 정책(영역 8) | `alert.threshold_window_max_sec` | 86400 | 경보 정책 `THRESHOLD`의 시간 창 최대값(초) | 캐시 후 | O (60 ~ 604,800) |
| 시스템(영역 8) | `system.heartbeat_stale_sec` | 30 | 서비스 상태: 마지막 heartbeat가 이 초보다 오래되면 비정상 | 캐시 후 | O (20 ~ 600) |
| 시스템(영역 8) | `system.storage_top_limit` | 10 | 저장 공간 화면에 보여 줄 큰 테이블 수 | 캐시 후 | O (1 ~ 100) |
| 시스템(영역 8) | `system.audit_value_max_chars` | 2000 | 관리자 작업 이력의 변경 전/후 값 표시 최대 글자 수(넘으면 잘라서 표시) | 캐시 후 | O (100 ~ 100,000) |
| 분석(영역 4) | `analysis.override_reason_max` | 500 | 위험 등급 재정의 요청 사유 최대 길이(글자). 컬럼 길이(500) 이하여야 함 | 캐시 후 | O (10 ~ 500) |
| 분석(영역 4) | `analysis.override_comment_max` | 500 | 재정의 승인·반려 의견 최대 길이(글자). 컬럼 길이(500) 이하 | 캐시 후 | O (10 ~ 500) |
| 분석(영역 4) | `analysis.related_window_hours` | 24 | 연관 이벤트·3줄 요약 맥락을 찾는 위협 전후 범위(시간) | 캐시 후(이미 만든 요약은 그대로) | O (1 ~ 168) |
| 분석(영역 4) | `analysis.summary_context_types` | 5 | 3줄 요약 둘째 줄에 적는 이벤트 유형 최대 개수(건수 많은 순) | 캐시 후(이미 만든 요약은 그대로) | O (1 ~ 20) |
| 분석(영역 4) | `analysis.summary_timeout_ms` | 500 | 3줄 요약 생성 쿼리 시간 상한(ms). 넘으면 요약 없이 두고 상세를 열 때 다시 시도 | 캐시 후 | O (100 ~ 10,000) |
| 분석(영역 4) | `analysis.summary_scan_max` | 10000 | 요약 맥락 집계가 읽는 연관 이벤트 최대 수(최근순, 닿으면 `이상` 표시) | 캐시 후(이미 만든 요약은 그대로) | O (100 ~ 100,000) |
| 탐지(영역 5) | `detect.default_window_sec` | 300 | 기본 탐지 시간 창. **코드가 읽지 않는다(예약, C.4)** | 캐시 후 | O (1 ~ 86,400) |
| 탐지(영역 5) | `detect.default_threshold` | 10 | 기본 탐지 임계 횟수. **코드가 읽지 않는다(예약, C.4)** | 캐시 후 | O (1 ~ 100,000) |
| 탐지(영역 5) | `detect.startup_lookback_min` | 60 | 탐지기가 처음 시작할 때(`parse_cursor`의 `detector` 행이 없을 때) 되짚을 과거 범위(분). 그 뒤에는 쓰지 않음 | 캐시 후, 처음 시작에만 | X (읽기 전용) |
| 탐지(영역 5) | `detect.advisory_lock_key` | 5200517 | 탐지 중복 실행 방지용 advisory lock 키(정수) | 캐시 후 | X (읽기 전용) |
| 탐지(영역 5) | `detect.cursor_lag_sec` | 10 | 만든 지 이 초가 지난 이벤트만 탐지(커밋이 늦은 낮은 번호 누락 방지). 탐지 지연이 이만큼 늘어남 | 캐시 후 | O (0 ~ 600) |
| 탐지(영역 5) | `detect.match_max_chars` | 1024 | 조건의 `contains`·`regex`가 검사하는 필드 값 앞부분 길이(글자) | 캐시 후 | O (64 ~ 100,000) |
| 탐지(영역 5) | `detect.heartbeat_sec` | 10 | 탐지기 상태(`DETECTOR`) 갱신 주기(초) | 캐시 후 | X (읽기 전용) |
| 탐지(영역 5) | `detect.time_window_max_sec` | 86400 | 규칙 시간 창 최대(초). 등록·수정 때 검증 | 캐시 후 | O (60 ~ 604,800) |
| 탐지(영역 5) | `detect.suppress_max_sec` | 86400 | 규칙 중복 억제 시간 최대(초) | 캐시 후 | O (0 ~ 604,800) |
| 탐지(영역 5) | `detect.rule_conditions_max` | 20 | 규칙 하나의 조건 최대 개수 | 캐시 후 | O (1 ~ 100) |
| 탐지(영역 5) | `detect.in_list_max` | 200 | `in` 연산자 값 목록 최대 개수 | 캐시 후 | O (1 ~ 10,000) |
| 탐지(영역 5) | `detect.regex_max_len` | 256 | 조건 정규식 최대 길이(글자). 등록 때와 실행 때 모두 확인 | 캐시 후 | O (16 ~ 4,096) |
| 탐지(영역 5) | `detect.regex_timeout_ms` | 100 | 조건 정규식 1회 실행 시간 상한(ms). 넘으면 불일치로 처리 | 캐시 후 | O (10 ~ 1,000) |
| 탐지(영역 5) | `detect.regex_timeout_max_per_run` | 3 | 한 실행에서 규칙 하나의 정규식 시간 초과가 이 횟수를 넘으면 그 실행 동안 규칙을 건너뜀 | 캐시 후 | O (1 ~ 20) |
| 탐지(영역 5) | `detect.max_threats_per_rule_run` | 50 | 한 실행에서 규칙 하나가 만드는 위협 이벤트·경보 최대 수(넘으면 경고 후 건너뛰고 커서는 지나감) | 캐시 후 | O (1 ~ 10,000) |
| 탐지(영역 5) | `detect.window_scan_max` | 10000 | 조건·예외가 있는 반복 행위 규칙이 그룹 키별로 읽는 시간 창 이벤트 최대 수(닿으면 관측값에 `이상`) | 캐시 후 | O (100 ~ 1,000,000) |

### A.2 환경변수 (`.env`, 기본값은 `config.py`)

모두 **재시작해야** 반영된다. 웹·수집기·파서·탐지기가 같은 `.env`를 읽는다. 새 의존성 `regex`(`requirements.txt`)를 설치해야 탐지기와 파서가 뜨고, PDF 보고서에는 `fpdf2`와 서버의 한글 글꼴 파일이 필요하다(7.11). 앞부분 6개는 필수다.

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
| 탐지기(영역 5) | `DETECTION_INTERVAL_SEC` / `DETECTION_BATCH_SIZE` | `10` / `1000` | 탐지기(`python -m detector`)의 실행 주기(초) / 한 번에 읽는 이벤트 수. 예전 `DETECTION_ENABLED`(웹 안 실행 여부)와 `DETECTION_STARTUP_LOOKBACK_MIN`(설정값 `detect.startup_lookback_min`으로 이동)은 삭제되어 `.env`에 남아 있어도 무시된다 |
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
| 웹(7장) | `REPORT_FONT_DIRS` | `/usr/share/fonts:/usr/local/share/fonts` | PDF 글꼴(`report.font_path`)이 있어도 되는 디렉터리(콜론 구분, 실제 경로 기준). 재시작해야 반영 |
| 웹(8장) | `STORAGE_PATH` | (빈 값 = `/`) | 저장 공간 화면의 디스크 사용량 경로. 앱 롤은 PostgreSQL `data_directory`를 읽을 권한이 없어서 설정으로 가리킨다. DB가 웹과 같은 호스트일 때만 의미가 있다. 재시작해야 반영 |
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

분석·위험 등급 API(영역 4)는 4장이 다룬다. 경로는 `/analysis/*`이고 POST는 본문이 없어도 `{}`를 보낸다(4.7).

| 영역 | 메서드 | 경로 | 권한 | 장 |
|---|---|---|---|---|
| 분석 | GET | `/analysis/threats`, `/analysis/threats/<id>` | 로그인(원문·계정·요약은 VIEWER 마스킹) | 4.3, 4.8 |
| 분석 | GET | `/analysis/threats/<id>/related` | 로그인(`by=user`는 ADMIN·ANALYST) | 4.5 |
| 분석 | GET | `/analysis/overrides` | 로그인 | 4.7.1 |
| 분석 | POST | `/analysis/threats/<id>/overrides` | ADMIN·ANALYST | 4.6, 4.7.2 |
| 분석 | POST | `/analysis/overrides/<id>/approve`, `/reject` | ADMIN(요청자 제외) | 4.6, 4.7.2 |
| 분석 | POST | `/analysis/overrides/<id>/cancel` | 요청자 본인(ADMIN·ANALYST) | 4.6, 4.7.2 |

탐지·경보 API(영역 5)는 5장이 다룬다. 경로는 `/rules`, `/threats`, `/alerts`다(예전 메모의 `/detection-rules`가 아니다). 응답·검증·상태코드는 5.7.

| 영역 | 메서드 | 경로 | 권한 | 장 |
|---|---|---|---|---|
| 탐지 | GET | `/rules`, `/rules/<id>` | 로그인 | 5.7.1 |
| 탐지 | POST, PUT, DELETE | `/rules`, `/rules/<id>` | ADMIN | 5.7.1 |
| 탐지 | PATCH | `/rules/<id>/active` | ADMIN | 5.7.1 |
| 탐지 | GET | `/threats`, `/threats/<id>` | 로그인(원문·계정·관측값은 ADMIN·ANALYST만, VIEWER는 마스킹) | 5.7.2, 5.8 |
| 경보 | GET | `/alerts`, `/alerts/summary`, `/alerts/<id>`, `/alerts/<id>/history` | 로그인 | 5.7.3 |
| 경보 | PATCH | `/alerts/<id>/status`, `/alerts/<id>/false-positive` | ADMIN·ANALYST | 5.7.3 |
| 개발 | POST | `/dev/simulate/<시나리오>`, `/dev/detect` (`APP_PROFILE=dev`일 때만) | ADMIN | 5.7.4 |

통합 대시보드 API(영역 6)는 6장이 다룬다.

| 영역 | 메서드 | 경로 | 권한 | 장 |
|---|---|---|---|---|
| 대시보드 | GET | `/dashboard?period=1h\|24h\|7d` | 로그인(VIEWER는 계정·경보 제목 없음). 429(동시 상한), 503(시간 초과) | 6.6.1, 6.7 |
| 대시보드 | GET, PUT | `/dashboard/preferences` | 로그인(자기 설정만) | 6.6.2 |
| 대시보드 | CLI | `flask --app run dashboard-rebuild --from YYYY-MM-DD --to YYYY-MM-DD` | 서버에서 직접 실행 | 6.4, 6.6.3 |

보고서 관리 API(영역 7)는 7장이 다룬다. **모든 경로가 ADMIN·ANALYST 전용(VIEWER 403)**이다.

| 영역 | 메서드 | 경로 | 권한 | 장 |
|---|---|---|---|---|
| 보고서 | GET | `/reports/preview?period_type=&date=&items=` | ADMIN·ANALYST | 7.6 |
| 보고서 | POST | `/reports` (본문 `{period_type, date, items, format}`, 응답은 PDF·CSV 파일) | ADMIN·ANALYST | 7.6 |
| 보고서 | GET | `/reports` (이력) | ADMIN·ANALYST | 7.6 |
| 보고서 | GET | `/reports/<id>/download` (저장된 조건으로 다시 생성) | ADMIN·ANALYST | 7.4, 7.6 |

시스템 설정 API(영역 8)는 8장이 다룬다.

| 영역 | 메서드 | 경로 | 권한 | 장 |
|---|---|---|---|---|
| 설정 | GET | `/settings` (모든 키와 메타데이터) | ADMIN | 8.3, 8.9 |
| 설정 | PUT | `/settings/<key>` (보관 기간 단축은 202 예약) | ADMIN | 8.3, 8.4.2 |
| 설정 | DELETE | `/settings/<key>/pending` (단축 예약 취소) | ADMIN | 8.4.2 |
| 설정 | GET | `/settings/alert-policy`, `/settings/thresholds` | 로그인 | 8.5 |
| 설정 | PUT | `/settings/alert-policy` | ADMIN | 8.5 |
| 설정 | GET, PUT | `/settings/preferences` (테마·목록 칼럼) | 로그인(자기 설정만) | 8.6 |
| 시스템 | GET | `/system/status` | 로그인 | 8.7 |
| 시스템 | GET | `/system/storage` | ADMIN | 8.7 |
| 시스템 | GET | `/system/audit-log`, `/system/login-history` | ADMIN | 8.8 |
| 시스템 | CLI | `flask --app run purge [--dry-run]` | 서버에서 직접 실행 | 8.4 |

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
2. **정규식 실행 시간은 `parse.regex_timeout_ms`(100ms)로 제한한다.** 관리자 정규식은 `regex` 모듈로 컴파일해 `timeout=`을 건다(5장 5.9와 같은 방식). program·match가 넘으면 그 규칙 불일치(다음 규칙으로), 필드 추출이 넘으면 `REGEX_TIMEOUT` 실패다. 규칙은 지금 SQL 시드뿐이고 본문 시작 고정·`{0,N}` 상한·앞 2,048글자 제한(`PARSE_MATCH_MAX_BYTES`)도 함께 쓴다. 시간 제한은 정규식 한 번 호출 단위다.
3. **잠금 이벤트(`siren_account_locked`)는 잠금 뒤 시도가 있어야 생긴다.** `login_history`의 `LOCKED` 행(잠금 중 첫 시도)이 기준이라, 잠금된 뒤 시도가 한 번도 없으면 만들어지지 않는다. 실제·가짜 잠금을 같은 모양으로 유지하기 위한 선택이다.
4. **자체 이벤트는 파서가 켜져 있어야 만들어지고, 첫 기동 때는 소급하지 않는다.** 커서가 없으면 현재 최대 ID부터 시작한다. `created_at`이 5초(`parse.self_watch_lag_sec`) 지난 행만 읽어 이벤트 생성이 그만큼 늦다.
5. **성공한 건은 재파싱하지 않는다.** 규칙을 고쳐도 이미 만든 이벤트는 그대로다.
6. **규칙은 SQL 시드로만 관리한다.** 화면에서 수정할 수 없고, 08을 다시 실행하면 같은 이름 규칙의 내용이 덮어써진다.
7. **RFC 3164 시각은 추정이다.** 연도는 가장 가까운 해로, 시간대는 `parse.default_timezone`으로 가정한다. 시계 차이가 300초를 넘으면 `event_time`이 수신 시각으로 바뀐다(업로드 제외). 장비 시간대가 다르면 실제 사건 시각이 보정되어 수신 시각으로 기록될 수 있다(`claimed_time`에 원문 시각).
8. **반복 메시지 펼치기는 상한 10건**이다. `message repeated 500 times`도 10건으로 잘리고 `extra.repeat_truncated`가 남는다. 송신 서버에서 `$RepeatedMsgReduction off`를 권장한다.
9. **`syslog_generic`이 대부분이다.** 실제 로그 1,884건 중 1,468건이 일반 Syslog다. 새 규칙이 필요한 로그는 프로그램별로 집계해서 찾는다.
10. **원본 검색은 기간(7일)·건수(1,000건)·시간(5초) 제한 안에서만 동작한다.** `ILIKE`라 대량 기간에는 느리다.
11. **VIEWER는 원문·사용자명·`extra` 대부분을 볼 수 없다.** 허용 목록 방식이라 새 `extra` 키는 기본 숨김이다. 분석이 필요한 사용자는 ANALYST 이상이어야 한다.
12. **원본이 보관 기간 경과로 삭제되면** 이벤트 상세의 `raw`가 null이다. `parse_result` 행은 재시도마다 늘어난다. 보관 기간이 지난 월 파티션은 8장의 정리가 지운다(8.4).
13. **패키지 이름 `parser`**는 Python 3.9 이하의 표준 `parser` 모듈과 겹친다(3.10에서 제거). 개발 VM은 3.10이다.
14. **자체 기록 syslog 사본은 로컬 syslog에 의존한다.** rsyslog가 꺼져 있거나 전송 규칙(2.8.4)이 없으면 외부 보관 사본이 없다(DB 감시 이벤트에는 영향 없음). 큐가 가득 차면 버린다.
15. **pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행해야 한다**(3.11). 아니면 테스트가 실제 syslog로 보내 오탐 경보를 만든다.

### C.4 탐지·경보 (5장)

1. **정규식 시간 제한은 정규식 한 번 호출 단위다.** `regex` 모듈의 `timeout=`(`detect.regex_timeout_ms`, 100ms)으로 자르고, 넘으면 불일치로 처리한다. 한 실행에서 `detect.regex_timeout_max_per_run`(3)번을 넘은 규칙은 그 실행 동안 건너뛴다. 이 사이에 규칙은 이벤트 몇 건을 놓칠 수 있고(그 건들은 불일치로 처리됨), 다음 실행에서 다시 시도한다. `dangerous_regex()`는 여전히 휴리스틱이다(`(.*?,){20}z`는 통과하지만 시간 제한이 자른다). 등록 검증은 표준 `re`로 컴파일하고 실행은 `regex` 모듈이라 두 문법이 미세하게 다를 수 있다. `regex` 모듈은 새 의존성이다.
2. **탐지에는 지연이 있다.** 커서 지연 10초 + 주기 10초 때문에 이벤트가 만들어진 뒤 최대 20초쯤 지나 탐지된다.
3. **오래 열린 트랜잭션이 있으면 탐지가 늦어진다(이벤트를 잃지는 않는다).** 커서는 "번호순으로 이어진 준비된 이벤트"만 처리한다. 준비 조건에 "그 행보다 먼저 시작한 미커밋 트랜잭션이 없음(`xmin` 스냅샷)"이 있어서, **PostgreSQL 클러스터 어디에서든** 오래 열려 있는 트랜잭션(다른 DB, 관리자의 `psql` 세션 포함)이 있으면 그 시작 이후의 이벤트 탐지가 그 트랜잭션이 끝날 때까지 밀린다. 끝나면 번호순으로 따라잡는다. 건너뜀은 없다.
4. **탐지기를 처음 시작할 때 소급은 60분까지다.** 그보다 오래된 이벤트는 탐지하지 않는다. 최근 60분에 이벤트가 하나도 없으면 현재 최대 `event_id`부터 시작한다. 커서가 생긴 뒤에는 탐지기를 오래 꺼 두어도 켜면 이어서 따라잡는다.
5. **억제 시간 안의 후속 이벤트는 새 경보를 만들지 않는다.** 기존 위협에 붙어 이벤트 수만 늘고(근거 연결은 위협당 500건까지) 팝업도 뜨지 않는다. 앞 경보가 확인(`ACK`) 상태면 담당자는 목록의 `반복 N회`로만 계속되는 공격을 알 수 있다. 반복 행위의 시간 창은 DB에서 다시 세므로 배치 경계에서는 합산된다.
6. **근거 이벤트 연결은 위협 1건당 최근 500건이다.** 반복 행위의 `event_count`는 센 전체 개수지만, 조건·예외가 있는 규칙은 `detect.window_scan_max`(10,000)건까지만 읽으므로 그 이상은 `이상`으로 표시되고 정확한 수가 아니다.
7. **위협 생성 상한(`detect.max_threats_per_rule_run`, 50)을 넘은 이벤트는 위협이 되지 않는다.** 규칙 하나가 한 실행에 50건을 만들면 나머지 이벤트는 커서만 지나간다. 진짜 대규모 공격이 여러 그룹 키에서 일어나면 일부는 경보가 없을 수 있다(경고 로그는 남는다). 폭주 방지와 놓침 사이의 선택이다.
8. **`detect.default_window_sec`, `detect.default_threshold`는 코드가 읽지 않는다.** 06이 넣은 예약값이다. 규칙마다 시간 창·임계를 직접 쓴다.
9. **경보 정책(`alert_policy`)은 화면·API가 없다.** DB에서 직접 바꾼다. `THRESHOLD` 모드는 구현되어 있지만 기본 정책은 모두 `IMMEDIATE`/`NONE`이다.
10. **탐지 규칙 목록(`GET /rules`)은 VIEWER도 본다.** 그 응답의 조건(정규식·값 포함)은 마스킹하지 않는다. 규칙 정보가 알려지면 우회가 쉬워지므로 VIEWER를 신뢰하지 않는 환경이면 조회도 막아야 한다. (위협 상세의 `evidence.cond`는 이제 VIEWER에게 가려진다. 5.8.)
11. **경보 제목은 마스킹하지 않는다.** 만들 때 계정을 넣지 않는 방식이다. 새 규칙을 만들 때 제목 형식이 계정을 담지 않는지 확인해야 한다. 출발지 IP와 호스트명은 VIEWER에게도 보인다.
12. **시드 규칙 보정(09)은 "시드 그대로"일 때만 적용된다.** 관리자가 규칙을 한 번이라도 고치거나 켜고 끈 적이 있으면 09를 다시 실행해도 바뀌지 않는다(의도한 동작).
13. **`/dev/detect`는 "준비된" 이벤트만 본다.** `simulate` 직후(10초 안)에는 `processed: 0`이 나올 수 있다(5.7.4). 탐지기가 돌고 있으면 `skipped: true`일 수 있다.
14. **탐지기가 죽어도 알림은 오지 않는다.** 탐지기 상태(`DETECTOR`)는 8장의 시스템 정보 화면과 `GET /api/system/status`가 보여 주고(마지막 신호가 `system.heartbeat_stale_sec` 30초보다 오래되면 비정상) DB(`service_status`)에서도 볼 수 있지만, 중지를 경보로 연결하지는 않는다.
15. **탐지기를 여러 개 띄워도 빨라지지 않는다.** advisory lock으로 한 번에 한 곳만 처리한다(중복은 없다).
16. **테스트**: `tests/test_detect_h2.py`, `test_detect_engine.py`, `test_detect_api.py`. 전달받은 전체 결과는 pytest 584 passed, 2 skipped이고 이 문서를 쓰면서 직접 돌리지는 않았다. pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행한다(3.11).

### C.5 분석·위험 등급 (4장)

1. **ADMIN이 한 명이면 그 ADMIN이 낸 재정의는 승인할 수 없다.** 요청자 본인은 승인·반려가 막혀 있고(앱 + DB `CHECK`) 취소만 된다. 운영은 ADMIN을 둘 이상 둔다. ANALYST의 요청은 ADMIN 한 명이어도 승인된다.
2. **요약 1–2줄은 한 번 만들면 다시 만들지 않는다.** 2번째 줄(맥락)은 그 시점의 사실이고, 오래된 위협의 요약은 **상세를 처음 연 시점**에 만들어지므로 그 시점 기준의 맥락이다. 3번째 줄(판정)은 읽을 때마다 현재 등급·경보 번호로 만든다. 맥락 집계는 최근 `analysis.summary_scan_max`(10,000)건까지만 읽으므로 그 수에 닿으면 `(최근 N건 이상 중 집계)`로 표시되고 정확한 건수가 아니다. 요약 생성이 시간 상한(`analysis.summary_timeout_ms`, 500ms)에 걸려 실패하면 상세의 `summary`는 `null`이고 다음에 상세를 열 때 다시 시도한다.
3. **요약은 고정 템플릿이다.** 원인 추정이나 자연어 설명은 없다(외부 LLM 미사용, 의도한 결정). 요약 문구를 바꿔도 이미 저장된 요약은 안 바뀐다.
4. **재정의는 `threat_event`와 `alert`만 바꾼다.** `normalized_event.severity`는 그대로라서 이벤트 검색의 위험 등급과 위협의 등급이 달라질 수 있다(연관 이벤트 목록의 `severity`).
5. **경보가 이미 있는 위협의 등급을 낮춰도 경보는 사라지지 않는다.** 등급만 바뀐다(예: INFO). 경보가 없는 위협의 등급을 올릴 때만 `alert_policy`에 따라 경보가 새로 생긴다. 정책이 `NONE`(INFO 기본)이면 올려도 경보가 안 생길 수 있다.
6. **닫힌(`RESOLVED`)·오탐 경보도 등급이 바뀐다.** 상태는 다시 열지 않으므로 등급 변경을 알리는 곳은 `alert_history`뿐이다.
7. **재정의 사유·처리 의견·요청자·처리자는 VIEWER에게 가려진다**(`null`, `reason_masked`·`comment_masked`·`actor_masked`). 경보 이력의 `SEVERITY` 의견도 마찬가지다. 반대로 ADMIN·ANALYST 화면에는 그대로 보이므로, 사유에 계정·토큰 같은 민감한 값을 적지 않도록 안내하는 편이 좋다.
8. **연관 이벤트 범위는 위협 전후 24시간(`analysis.related_window_hours`)이고 한 번에 최대 200건**(`size`)이다. 그 밖의 이벤트는 3장 이벤트 검색으로 본다. 출발지 IP나 계정이 없는 위협은 연관 이벤트를 찾을 수 없다(400).
9. **목록은 탐지 시각 기준 최대 7일**(`ui.raw_search_max_days`)이다.
10. **한 위협에 대기 중 요청은 하나다.** 등급을 다시 바꾸려면 기존 요청을 승인·반려·취소해야 한다. 이미 승인된 등급을 되돌리는 것도 새 요청이다(이력이 쌓인다). 요청 뒤 위협 등급이 다른 경로로 바뀌면 승인은 409다.
11. **요약의 VIEWER판이 없는 행(직접 넣은 요약 등)은 VIEWER에게 `null`이다**(fail-closed). 출발지 IP가 없는 위협의 계정 기준 맥락(2줄)은 VIEWER에게 안내 문구로 바뀐다. 계정을 숨길지는 `summary.account_masked` 한 곳의 판정이다. 연결된 이벤트 중 하나라도 로그인 실패 계열이면 숨기므로 숨김이 넓은 편이다(안전 쪽).
12. **재정의 요청·취소의 반복에는 횟수 제한(rate limit)이 없다.** 한 사용자가 요청과 취소를 계속 반복해 `severity_override`·`admin_audit_log` 행을 늘릴 수 있다. 승인에는 다른 ADMIN이 필요해 경보가 쏟아지지는 않는다. 필요하면 사용자당 요청 횟수 제한을 둔다.
13. **테스트**: `tests/test_analysis.py`(16), `test_analysis_security.py`(9), `test_analysis2.py`(26). 전체 pytest는 626 passed, 2 skipped(전달받은 결과이고 이 문서를 쓰면서 직접 돌리지는 않았다). 동시성 시험은 이중 승인과 승인 대 취소가 정확히 200 하나, 409 하나임을 확인한다. pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행한다(3.11). 화면(`AnalysisPage.jsx`)의 동작은 눌러 보며 확인하지 않았다.

### C.6 통합 대시보드 (6장)

1. **늦게 저장된 과거 이벤트는 대부분 자동으로 반영되지만, 마진 창보다 오래된 것은 놓친다.** 워터마크(`dashboard_dirty`) − `dashboard.stat_dirty_margin_sec`(600초) 이후에 저장된 이벤트만 본다. 탐지기가 오래 꺼져 있던 사이에 저장된 늦은 이벤트, 이전 설계 시절의 옛 집계는 `dashboard-rebuild`(한 번에 최대 31일)로 고친다. `raw_log`는 감지 대상이 아니다(집계 기준이 넣은 시각이라 늦은 행이 생기지 않는다고 보는 것이다).
2. **집계는 탐지기가 돌 때만 진행되고, 회차당 최대 2시각이라 백필이 느리다.** 집계는 로그 보관 기간 전체(기본 400일, `dashboard.stat_backfill_hours` 9,600시간)를 대상으로 하므로 처음 따라잡는 데 **약 13시간**이 걸린다(10초 회차 × 2시각). 그동안 안 채워진 시각은 대시보드가 원본에서 실시간으로 센다(느리지만 틀리지 않다). 오래된 달은 `dashboard-rebuild`(31일씩)로 먼저 채울 수 있다. 400일보다 오래된 시각, 가장 오래된 원본보다 앞 시각은 집계하지 않는다. 옛 집계 행은 8장의 보관 기간 정리가 지운다.
3. **한 시각이 3번 실패하면 더 시도하지 않는다.** 그 시각은 계속 원본에서 센다(ERROR 로그). 원인을 고친 뒤 `dashboard-rebuild`로 다시 집계해야 한다. `stat_hour_state.last_error`에 마지막 오류가 남는다.
4. **조회 쿼리가 무거울 수 있다.** 집계 밖 구간(현재 시각, 안 채워진 시각, 실패한 시각, 1시간 기간 전체)은 원본에서 센다. 쿼리 시간 상한(`LOGS_QUERY_TIMEOUT_MS`)에 걸리면 **503**이다. 결과는 10초(`dashboard.cache_sec`) 캐시되므로 숫자가 최대 그만큼 늦다.
5. **동시 계산 상한(`dashboard.max_concurrent` 4)과 캐시는 프로세스마다 따로다.** 웹을 여러 프로세스로 띄우면 상한도 프로세스별로 적용되고 캐시도 공유되지 않는다. 상한을 넘으면 429이다(캐시가 맞으면 상한에 걸리지 않는다).
6. **`1h` 기간은 5분 단위라 집계를 쓰지 못하고 항상 원본에서 센다.** 이벤트가 매우 많으면 이 기간이 가장 무겁다.
7. **칸은 시간·5분 정각 단위다.** `24h`는 정확히 24시간이 아니라 **현재 정각에서 23시간 전까지의 시간 칸 24개**(현재 시간은 진행 중)다. `7d`의 일별 값도 첫 날과 마지막 날은 일부 시간만 포함한다.
8. **위협·경보 위젯과 이벤트 위젯은 시각 축이 다르다.** 이벤트는 `event_time`, 위협·경보는 탐지·생성 시각이라 오래된 로그를 업로드하면 이벤트는 과거 칸에, 위협은 현재 칸에 잡힌다. 주요 공격 IP TOP은 이벤트 수가 아니라 위협 수다(동점은 IP 순서).
9. **미확인 경보 수는 기간과 무관하게 모든 `NEW`를 센다.** 선택한 기간 안의 경보 수와 다를 수 있다.
10. **공격 유형은 `event_type.attack_type` 매핑이 있는 유형만 센다.** 매핑이 NULL이거나 새 이벤트 유형에 값을 안 넣으면 그 이벤트는 공격 유형에서 빠진다(이벤트 총수에는 들어간다).
11. **VIEWER는 대시보드에서 계정을 전혀 볼 수 없고 최근 경보의 제목도 `null`이다**(대신 규칙 이름). 성공한 로그인의 계정도 숨긴다(4장의 판정보다 엄격).
12. **`user_preference.theme`, `list_columns`는 쓰지 않는다.** 표에만 있고 대시보드는 `dashboard_period`, `dashboard_widgets`만 쓴다(영역 3·8에서 쓸 예정).
13. **화면의 자동 새로 고침은 탭이 보일 때만 동작한다.** 세션을 연장하지 않으므로 오래 방치하면 세션이 만료된다.
14. **차트는 SVG·CSS라 확대·인쇄 기능이 단순하다.** 화면(`DashboardPage.jsx`)의 동작은 눌러 보며 확인하지 않았다.
15. **테스트**: `tests/test_dashboard.py`, `test_dashboard2.py`. 첫 구현의 11 passed는 재작업 전 결과이고, 재작업 뒤 전체 결과는 694 passed, 2 skipped다(6.12). pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행한다(3.11).

### C.7 보고서 관리 (7장)

1. **보고서 파일이 서버에 없다.** 다시 내려받기는 **저장된 조건으로 다시 계산**하므로 **숫자가 처음과 다를 수 있다**(늦게 들어온 로그, 진행 중이던 기간이 끝남, 데이터 삭제 등). 이력은 그때의 내용이 아니라 조건의 기록이다. 제출한 보고서와 같은 내용이 필요하면 내려받은 파일을 보관해야 한다.
2. **진행 중인 기간의 보고서는 생성 시각까지의 숫자다.** 오늘이 포함된 일간·주간·월간은 `진행 중`으로 표시되고, 다시 내려받으면 더 늘어난다.
3. **예약(자동) 생성이 없다.** 사람이 요청해야 만들어진다(기능정의서에 없다).
4. **PDF에는 한글 글꼴 파일이 필요하다.** 기본값은 시스템의 Noto CJK TTC다. 글꼴은 `.env`의 `REPORT_FONT_DIRS` 아래, `.ttf`/`.otf`/`.ttc`, 50MB 이하여야 한다. 서버에 없거나 조건을 못 지키면 PDF는 500(실패 이력, 응답에는 경로 없음)이고 CSV는 영향이 없다. 경로와 TTC 면 번호는 환경마다 달라 `report.font_path`·`report.font_index`로 맞춰야 한다. `fpdf2`가 설치되어 있어야 한다.
5. **PDF는 단순하다.** 표와 막대만 있고 차트·표지·목차·페이지 머리글이 없다. 구분 이름은 60자까지만 표시한다. 정교한 서식이 필요하면 CSV를 엑셀에서 쓴다.
6. **CSV 수식 이스케이프가 값을 바꾼다.** `=`, `+`, `-`, `@`, 탭, CR, LF, 전각 `＝＋－＠`로 시작하는(앞 공백을 뺀 뒤에도) 문자열 앞에 `'`가 붙는다(엑셀 수식 주입 방지). 수치 칸은 그대로다.
7. **동시 상한은 프로세스마다 따로다.** 생성·다시 내려받기 2(`report.max_concurrent`), 미리 보기 2(`report.preview_max_concurrent`), 사용자당 각 1건. 웹을 여러 프로세스로 띄우면 프로세스별이고 미리 보기 캐시(10초)도 공유되지 않는다. 넘으면 429이고 이력·감사에 남지 않는다. 보고서 한 건이 전체 30초(`report.timeout_ms`) 예산을 넘으면 503이다.
8. **대시보드와 같은 집계를 쓰므로 6장의 한계가 그대로 적용된다.** 집계되지 않은 시각은 원본에서 세어 느릴 수 있다. 그래서 **집계 안 된 시간이 48시간(`report.max_live_hours`)을 넘으면 503 `시간별 집계가 아직 따라잡는 중입니다`**를 돌려주고 원본을 훑지 않는다. 새로 설치했거나 탐지기를 오래 꺼 둔 직후의 월간·지난 달 보고서가 해당된다. 400일치 집계가 처음 따라잡는 데 약 13시간이 걸리므로 급하면 `dashboard-rebuild`(31일씩)로 먼저 채운다. 집계 뒤 늦게 저장된 이벤트는 자동 감지 전까지 옛 값일 수 있다(C.6).
9. **목록형 항목은 최대 `report.max_rows`(1,000)행이다.** 수집 대상이나 공격 유형이 그보다 많으면 잘린다. 공격 IP는 상위 `report.top_limit`(10)개다.
10. **주간은 월요일 시작이다.** 일요일 시작이나 임의의 7일(롤링)은 없다. 시각은 KST 기준이다.
11. **이력에는 보관 정책이 없다.** `report` 행은 쌓이기만 한다. `file_path`, `file_size`는 항상 NULL이고 `RUNNING` 상태는 쓰지 않는다.
12. **VIEWER는 보고서를 전혀 쓸 수 없다**(미리 보기, 이력 포함). 반대로 **ADMIN·ANALYST는 서로가 만든 보고서 이력을 보고 다시 내려받을 수 있다**(개인별 분리 없음. 보고서에는 집계 숫자만 있고, 내려받은 사람이 감사 기록에 남는다).
13. **테스트**: 전체 pytest **791 passed, 2 skipped, 0 failed**(2026-11-30, 전달받은 결과). 보고서·대시보드 테스트는 156 passed. pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행한다(3.11). 화면(`ReportsPage.jsx`)의 동작은 눌러 보며 확인하지 않았다.

### C.8 시스템 설정 (8장)

1. **보관 기간 정리는 월 단위라 데이터가 최대 약 한 달 더 남는다.** 파티션 범위 전체가 `cutoff` 이전이어야 `DROP`된다(DEFAULT 파티션만 행 단위로 지운다). 시간별 집계도 `cutoff`가 속한 달 시작 이전만 지운다.
2. **정리는 탐지기가 켜져 있을 때만 돈다.** `log.purge_time` 이후 첫 회차에 시작하고 덜 끝나면 10분 간격으로 하루 최대 6번 다시 한다. 못 끝낸 날은 다음 날 이어서 한다. `flask --app run purge`로 직접 할 수 있다. 잠금을 못 얻은 대상은 건너뛰므로 수집·파싱이 매우 바쁘면 완료가 늦어질 수 있다.
3. **정리는 되돌릴 수 없다.** 줄이기는 N일(기본 7일) 유예 뒤 적용되고 그 사이 취소할 수 있지만, 일단 적용되어 정리되면 영구히 사라진다. `purge --dry-run`으로 먼저 본다. 최소는 7일이고 DB 함수도 그보다 최근 `cutoff`를 거절한다.
4. **단축 예약의 취소는 ADMIN 누구나 할 수 있다.** 예약한 사람과 다른 관리자가 취소할 수 있으므로 관리자 사이의 신뢰가 전제다(모든 예약·취소는 감사 기록이고 예약은 HIGH 경보). 단축 예약 알림 이벤트(`siren_retention_reduce`)는 파서가 켜져 있어야 생긴다.
5. **위협·경보·감사 기록은 지우지 않는다.** `threat_event_link`는 남지만 원본이 삭제되면 위협 상세의 관련 로그 원문과 연관 이벤트가 비고 `purged_log_count`로 알려 준다. `report`, `login_history`, `admin_audit_log`는 보관 정책 없이 쌓인다.
6. **설정값은 프로세스마다 캐시(60초)라서 바꾼 뒤 최대 60초 늦게 반영된다.** 프로세스 시작 때만 읽는 값은 재시작해야 한다. `.env` 값(`STORAGE_PATH`, `REPORT_FONT_DIRS`)은 화면에서 못 바꾼다. 잠금 키·루프 주기·시간대·내부 대상 이름·글꼴 경로는 읽기 전용이다.
7. **고급 설정은 메타데이터의 범위와 알려진 쌍만 검사한다.** 8.3의 쌍 밖의 값 조합은 검사하지 않는다. 범위 안이어도 운영에 나쁜 값이 가능하다. 모든 변경은 감사에 남는다. 13을 다시 실행하면 범위 밖 값이 범위 안으로 조정된다.
8. **디스크 사용량은 DB가 웹과 같은 호스트일 때만 의미가 있고** `STORAGE_PATH`를 맞춰야 한다. 앱 롤은 PostgreSQL 데이터 디렉터리를 직접 읽지 못한다.
9. **상태 화면은 죽음을 알리기만 하고 알림을 보내지 않는다.** heartbeat가 30초 넘게 없으면 비정상으로 보일 뿐이다. `message`는 ADMIN에게만 보인다.
10. **계정 관리 화면은 없다.** 계정 생성·비활성화는 CLI(1.9)다.
11. **이력의 비밀 가림은 키 이름 규칙(`pass`, `pwd`, `secret`, `token`, `credential`, `hash`, `api_key`, `authorization`, `cookie`, `session`, `private`)으로만 한다.** 중첩 객체·목록 안쪽까지 보지만 이름에 안 걸리는 비밀 값이 값 안에 들어 있으면 보인다(ADMIN만 보는 화면). 2,000글자를 넘으면 잘린다. 로그인 이력은 알려지지 않은 계정의 실패 아이디만 앞 2글자 + `***`로 가린다.
12. **`public` 스키마 CREATE 회수는 스키마 소유자가 따로 실행해야 한다**(13은 소유자일 때만 직접 한다). 안 하면 `public`에 임의 객체를 만들 수 있는 롤이 정리 함수 이름 앞에 객체를 끼워 넣을 여지가 남는다(함수의 `search_path` 고정·`public.` 한정이 1차 방어다).
13. **테마 라이트·시스템은 CSS 변수로 구현되어 있어 새 화면이 색을 하드코딩하면 테마가 깨진다.** 외부 글꼴을 쓰지 않으므로 글꼴은 시스템 글꼴이다. 목록 칼럼 설정은 로그 조회의 정규화 이벤트 탭에만 적용된다.
14. **테스트**: `tests/test_settings.py`, `test_settings2.py`, `test_selfwatch.py`. 전체 pytest **1009 passed·4 skipped (실패 1건은 시험 가정 수정 후 재실행 통과, xfail 1건은 이후 수정)**(전달받은 결과). pytest는 `SIREN_SYSLOG_ENABLED=0`으로 실행한다(3.11). 화면(`SettingsPage.jsx`, 테마)의 동작은 눌러 보며 확인하지 않았다.

### C.9 설치·배포 (9장)

1. **로컬 syslog 위조**: 로컬 사용자는 `logger`나 127.0.0.1:514로 가짜 인증 로그를 보낼 수 있다(rsyslog 규칙은 원격에서 온 줄과 `siren` 프로그램 이름의 줄만 막는다). SIEM 서버에는 관리자만 로그인하게 한다.
2. **웹 워커가 여러 개(기본 2)면** 화면 캐시, 가짜 잠금, 비밀번호 오입력 카운터, 동시 실행 상한이 워커마다 따로다(C.0).
3. **DB `log_statement`가 `all`(또는 `ddl`)이면** 설치 때의 `ALTER ROLE ... PASSWORD`가 DB 서버 로그에 남을 수 있다.
4. 업그레이드 롤백은 프로그램만이다(DB는 백업에서 수동 복원, nginx·rsyslog·systemd 설정은 되돌리지 않음). 서비스를 시작한 뒤의 확인 실패는 롤백하지 않는다.
5. 01·02·04·05는 처음 설치 때만 적용된다. 이 테이블을 바꾸려면 새 번호의 멱등 SQL을 `ALL`·`RERUN`에 추가한다.
6. 업그레이드는 `siren.env`·인증서·방화벽을 바꾸지 않는다. wheel 고정 목록에 해시 검증(`--require-hashes`)은 없다.
7. 실제 깨끗한 Ubuntu·Rocky VM에서의 빌드·설치·업그레이드·제거는 확인하지 않았다(9.15).

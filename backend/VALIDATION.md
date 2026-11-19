# 검증 기록

## 실행 스크립트 기본 네트워크 접속 변경

- `scripts/manage.py`: 기본 host를 0.0.0.0으로 변경. `hostname -I`에서 IPv4를 감지해 로컬·네트워크 URL을 함께 출력. 복수 주소는 모두 표시하고 감지 실패 시 수동 주소 안내. README 사용법 갱신.
- 기본 사용자 서버와 충돌하지 않는 15000/15174 포트로 `--host` 없이 실행해 실제 0.0.0.0 바인딩, 로컬·네트워크 주소 출력, 프론트 `/` 및 프록시 `/api/health` HTTP 200 확인. 이후 스크립트 서버만 종료.
- `bash -n start.sh stop.sh`, Python 컴파일 통과. DB·의존성 변경 없음.

## 2026-11-16 루트 실행·종료 스크립트 검증

변경: `start.sh`, `stop.sh`, `scripts/manage.py` 추가, `.gitignore`의 `.run/` 제외, `frontend/vite.config.js`의 백엔드 포트 환경변수 지원, 루트 README 사용법 작성.

- `bash -n start.sh stop.sh`: 통과.
- `.venv/bin/python -m py_compile scripts/manage.py`: 통과.
- `/tmp`에서 프로젝트 절대 경로의 `start.sh --backend-port 15000 --frontend-port 15174` 실행: 통과. 기본 서버와 다른 포트 사용.
- 별도 Python 검증 프로세스 안에서 start → HTTP 조회 → 중복 start → stop → 반복 stop 순서로 검증. `/` 및 `/api/health` HTTP 200 확인. 중복 실행은 종료 코드 1로 차단.
- stop 이후 15000·15174 연결 종료 확인. 기존 사용자 서버 5000·5173의 HTTP 200 유지 확인.
- 기본 포트의 수동 서버가 실행 중인 상태에서 start: `127.0.0.1:5000를 사용할 수 없습니다`로 안전 중단 확인.
- frontend `npm run lint`, `npm run build`: 통과.
- 최초 `/tmp` 작업에서 상대 경로로 컴파일 점검을 실행해 경로 오류가 있었으며 프로젝트 루트에서 다시 수행해 통과. 개별 도구 호출 종료 후 임시 백그라운드 프로세스가 유지되지 않아, 같은 검증 프로세스 안에서 전체 수명주기를 재검증함.

기존 서버를 종료·재시작하지 않았고 DB 변경, 신규 패키지 설치, 커밋·푸시는 수행하지 않았습니다. `.run` 기록에는 프로세스 ID·시작 식별 정보만 저장하고 접속 비밀번호는 기록하지 않습니다. 런타임 파일은 소유자 전용 권한으로 생성합니다.

---

## 2026-11-16 인증 상태 화면·API 추가

- 변경 파일: `backend/app.py`, `frontend/src/App.jsx`, `frontend/src/App.css`, `backend/tests/test_api.py`, `backend/tests/test_auth.py`, `backend/tests/browser_check.py`, `backend/WBS_AUTH_IMPLEMENTATION.md`, 본 문서.
- 추가: 본인 계정/관리자의 타 계정 조회, 로그인 실패·잠금 시각, 실제 DB 정책, 현재 브라우저 세션 타임스탬프·남은 시간, bcrypt 메타데이터, 최신 인증·잠금·비밀번호 변경 이력. 화면에 직접 검증 순서 제공.
- 보호: 인증 필요, 타 계정은 ADMIN만 허용, 비밀번호·해시 원문·토큰 비반환. 상태 자동 조회는 마지막 활동 및 만료를 연장하지 않음. 실제 사용자 입력은 기존 정책에 따라 활동으로 기록.
- 명령: `PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v` → **23 통과 / 0 실패 / 0 건너뜀**, 실제 PostgreSQL 인증 통합 15건 포함. 임시 테이블만 사용하고 public 변경 없음.
- 명령: frontend에서 `npm run lint`, `npm run build` → 통과. 초기 lint의 Date.now 렌더 경고를 지연 초기화로 수정한 후 경고 없이 재검증.
- 브라우저 테스트에 새 메뉴 확인을 추가했으나 이전에 확인한 Chromium `libatk-1.0.so.0` 누락이 해결되지 않아 자동 UI 검증은 미완료. 패키지는 설치하지 않음.
- 실행 중인 사용자 서버를 종료·재시작하지 않음. Flask는 사용자 세션에서 재시작해야 새 API를 제공함. Vite는 변경된 React 소스를 반영. DB 삭제·초기화·정책 변경 및 커밋·푸시 없음.

---

## 2026-11-16 WBS(기능 상세) 재검토 후 보완

- 원본: `docs/경보기_SIEM_WBS_인증테이블_연계.xlsx`의 `WBS(기능 상세)`, 5~25행. 표준 라이브러리 zipfile·ElementTree로 직접 읽음. 말단 인증 기능 11개와 현재 React·Flask·DB 테스트를 대조함.
- 결과: 기본 기능 11개는 이미 구현되어 있었으나, 로그인 직후 비밀번호 정책 표시와 유니코드 길이·72바이트 표시의 불일치를 보완함. 상세 근거와 별도 `WBS` 시트의 미구현 전체 SIEM 영역은 `backend/WBS_AUTH_IMPLEMENTATION.md`에 기록.
- 변경: `backend/app.py` 로그인 응답에 DB 정책 포함, `frontend/src/App.jsx` 유니코드 문자 수와 UTF-8 72바이트 조건 표시, `backend/tests/test_auth.py` 정책 연동 회귀 테스트 1건 추가, 대응표·본 기록 업데이트.

| 검증 | 결과 |
| --- | --- |
| 실제 PostgreSQL 인증 통합 | 12 통과 / 0 실패 / 0 건너뜀 |
| 보안 함수·API 경계 | 8 통과 / 0 실패 / 0 건너뜀 |
| 전체 unittest | 20 통과 / 0 실패 / 0 건너뜀 |
| frontend lint | 통과 |
| frontend build | 통과 |
| Playwright 브라우저 테스트 | Chromium 시작 전 실패: `libatk-1.0.so.0` 누락, 종료 코드 1 |
| 기존 Vite API 프록시 `/api/health` | HTTP 정상 응답, database=connected |

실행 명령:

```bash
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v
# frontend 디렉터리에서
npm run lint
npm run build
# 프로젝트 루트에서
.venv/bin/python backend/tests/browser_check.py
curl --noproxy '*' --max-time 5 -sS http://127.0.0.1:5173/api/health
```

회귀 테스트는 실제 PostgreSQL의 TEMP 테이블만 변경하고 연결 종료 시 롤백했습니다. public 데이터·정책은 변경하지 않았습니다. 브라우저 자동화는 로그인 실행 전에 실패했으며 신규 패키지는 설치하지 않았습니다. 사용자 실행 서버의 종료·재시작 및 Git 커밋·푸시도 수행하지 않았습니다. Flask는 debug=False이므로 최신 응답의 적용에는 사용자 세션에서 Flask 재시작이 필요합니다. 프론트는 Vite가 변경을 반영합니다.

---

## 2026-11-16 현재 소켓 사용 가능 세션: 더미 적재 및 DB 통합 검증 완료

이 절은 아래 이전 세션의 연결 실패·DB 테스트 건너뜀 기록을 대체하는 최신 실행 결과입니다. 프론트 브라우저 검증의 이전 미완료 상태는 별개입니다.

### DB·스키마 및 충돌 사전 검토

- 기존 `.env`와 `backend/config.py`의 `config.connect()` 사용. 비밀번호·접속 URL은 출력하거나 기록하지 않음. 서버 버전 `160015`(PostgreSQL 16.15), 로컬 TCP 포트 5432 확인.
- `database/import_dummy.py`: public 스키마가 비어 있어야만 실행하는 적재기이므로 현재 44개 테이블에 적용하지 않음. 기존 빈 스키마용 동작은 유지.
- `dummy_data/siem_dummy_20261116.sql`: 테이블·인덱스·외래키·파티션·시퀀스 DDL과 COPY 데이터를 포함한 전체 덤프. DDL 및 setval은 실행하지 않음.
- `dummy_data/create-database.sql`: 역할·DB 최초 생성용으로 현재 DB에 불필요하여 미실행.
- `dummy_data/README.md`에 있는 스키마 삭제 절차는 실행하지 않음.
- 신규 `database/append_dummy.py`: COPY 블록만 읽어 실제 테이블의 자료형·NOT NULL·CHECK·고유 인덱스를 복제한 임시 테이블에서 검사. 파티션 COPY는 부모 테이블에 모아 실제 파티션 라우팅으로 검증.
- 기존 기준 데이터 33행: log_type 4, event_type 9, detection_rule 6, alert_policy 5, system_setting 8, service_status 1. 같은 키와 의미의 행은 기존 모든 컬럼 보존. 나머지 테이블은 같은 기본키의 내용이 다르면 적재 중단. 다른 고유키·외래키 충돌도 리허설에서 오류로 처리.
- 덤프와 다른 기존 값은 유지: event_type의 ATT&CK·공격 유형·기본 등급, SSH 규칙의 예외 조건·버전, LOW 경보 정책, 기준 행의 작성·수정 시각과 작성자, DETECTOR 메시지·heartbeat. 특히 SSH 예외 조건과 LOW 누적 경보는 덤프 문서와 현재 정책이 달라 동일한 탐지 재현을 보장하지 않음. 기존 정책을 덮어쓰지 않음.
- 탐지 데이터는 덤프에 들어 있는 사전 계산 결과를 적재함. 이번 검증은 탐지 엔진 재실행 검증이 아님.

### 트랜잭션 및 데이터 검증

- 기본 실행은 전체 리허설 후 ROLLBACK. `--apply`는 사전 충돌 검사 → SAVEPOINT 적재 리허설 → ROLLBACK TO SAVEPOINT → 최종 INSERT → COMMIT 순서. 실패는 전체 ROLLBACK.
- SERIALIZABLE 격리와 advisory lock 사용. 일반 테이블은 SHARE ROW EXCLUSIVE 잠금, UPDATE 권한이 없는 감사 로그 테이블은 ROW EXCLUSIVE 잠금 사용. 권한은 변경하지 않음.
- 외래키 의존 순서로 INSERT하며 제약조건을 비활성화하지 않음. 3개 부모 테이블과 18개 월별 파티션 확인. 11월 데이터가 기존 2026년 11월 파티션에 정상 라우팅됨. 다른 15개 파티션은 0건 유지.
- 시퀀스는 기존 진행값보다 뒤로 가지 않게 조정. 롤백되지 않는 setval 대신 트랜잭션에 포함되는 ALTER SEQUENCE RESTART 사용.
- 관리자 6명은 덤프의 bcrypt 해시를 그대로 적재하고 기존 `security.check_password()`로 전원 확인. 평문 비밀번호 신규 저장 없음.
- 별도 연결에서 커밋된 44개 테이블 건수 확인. 기존 기준 33행은 행 전체의 SHA-256 비교로 모든 컬럼 보존 재확인.
- 정규화 이벤트→원본 로그, 파싱 결과→원본 로그, 위협 근거→정규화 이벤트의 논리 참조 누락 각각 0건 확인. 스키마가 강제하지 않는 연결도 직접 검사함.
- 실제 적재 직후 동일 덤프를 다시 리허설: 추가 0건, 전체 ROLLBACK. 이후 로그인 등으로 동일 키의 행 내용이 바뀌면 재실행은 충돌 오류로 중단하는 것이 의도된 동작.
- 오류 주입 검증: 신규 감사 행과 잘못된 target_id를 가진 신규 위협 행을 COPY 데이터에 주입. 실제 리허설의 `threat_event_target_id_fkey`에서 ForeignKeyViolation 발생. 앞서 수행한 INSERT까지 전체 ROLLBACK되고 public 44개 테이블 전체 행의 해시가 실행 전후 동일함을 확인.
- 실제 public 더미 admin 로그인 200 및 대시보드 200 확인. 대시보드 값: 원본 로그 3,311, 위협 19, 신규 경보 3, 활성·미삭제 수집 대상 7. 이 로그인은 실제 세션과 로그인 이력을 각 1건 남겼고 더미 admin의 로그인 시각을 갱신함. 삭제하지 않고 아래 최종 건수에 포함.

### 테스트 결과와 수정

| 범위 | 통과 | 실패(오류 포함) | 건너뜀 |
| --- | ---: | ---: | ---: |
| 최초 DB 통합 실행 | 1 | 10 (assertion 실패 6, 오류 4) | 0 |
| 정책 조회 수정 후 DB 통합 실행 | 10 | 1 | 0 |
| 최종 실제 PostgreSQL 인증 통합 | 11 | 0 | 0 |
| 최종 보안 함수·API 경계 | 8 | 0 | 0 |
| 최종 unittest 전체 | 19 | 0 | 0 |

- DB 통합 11건은 각 setUp에서 기존 `config.connect()`로 실제 PostgreSQL에 접속하고 public 구조를 복제한 TEMP 테이블에서 실제 SQL을 실행. DB 연결 자체를 모킹하지 않음. Flask의 연결 제공 부분만 같은 실연결을 반환하도록 대체. 연결 종료 시 테스트 데이터 롤백. 운영 public 데이터와 격리됨.
- 최초 실제 오류: `ProgrammingError: only '%s', '%b', '%t' are allowed as placeholders, got '%''`. 인증 정책 조회의 `LIKE 'auth.%'`와 빈 매개변수 튜플이 충돌. `backend/app.py`에서 LIKE 값을 `%s` 매개변수로 전달하도록 수정.
- 두 번째 실패: `assertNotIn('password', str(response.json))`가 공개 필드 `password_changed_at`을 오탐. `backend/tests/test_auth.py`에서 비밀번호·해시 키 및 실제 평문·해시 값의 비노출을 검사하도록 수정. 변경 시각 필드는 유지.
- 초기 적재 검증에서 두 차례 `InsufficientPrivilege: permission denied for table admin_audit_log` 발생. 감사 테이블의 의도된 UPDATE 권한 제한 때문에 잠금 획득 단계에서 실패했으며 모두 롤백. 감사 테이블만 INSERT에 허용되는 잠금 모드로 조정 후 성공.
- 오류 주입: `ForeignKeyViolation: insert or update on table "threat_event" violates foreign key constraint "threat_event_target_id_fkey"`는 롤백 검증을 위한 의도적 실패. 최종 적재 오류 없음.
- 로그인 API 추가 검증에서 전체 public 불변을 기대한 검사는 실패함. 요청별 트랜잭션이 실제 로그인 활동을 커밋했기 때문이며, 세션·로그인 이력 각 1건과 더미 admin 로그인 시각 변경을 확인해 최종 결과에 반영. 최초 기준 33행의 보존에는 영향 없음.
- `npm run lint`: 통과. `npm run build`: 통과. Python unittest 최종 종료 코드 0. 신규 패키지 설치 없음.

### 테이블별 전후 건수

부모 테이블 건수에는 자식 파티션 행이 포함됩니다. 부모와 파티션 건수를 합산하면 중복됩니다. 최종 열에는 실제 로그인 검증에서 생긴 이력도 포함됩니다.

| 테이블 | 적재 전 | 적재 직후 | 검증 후 최종 | 최종 증가 |
| --- | ---: | ---: | ---: | ---: |
| admin_audit_log | 0 | 32 | 32 | +32 |
| admin_session | 0 | 34 | 35 | +35 |
| admin_user | 0 | 6 | 6 | +6 |
| alert | 0 | 19 | 19 | +19 |
| alert_history | 0 | 81 | 81 | +81 |
| alert_policy | 5 | 5 | 5 | +0 |
| collect_job | 0 | 86 | 86 | +86 |
| collect_target | 0 | 9 | 9 | +9 |
| detection_rule | 6 | 8 | 8 | +2 |
| event_type | 9 | 15 | 15 | +6 |
| incident | 0 | 3 | 3 | +3 |
| log_type | 4 | 4 | 4 | +0 |
| login_history | 0 | 89 | 90 | +90 |
| normalized_event | 0 | 3,259 | 3,259 | +3,259 |
| normalized_event_2026_10 | 0 | 0 | 0 | +0 |
| normalized_event_2026_11 | 0 | 3,259 | 3,259 | +3,259 |
| normalized_event_2026_12 | 0 | 0 | 0 | +0 |
| normalized_event_2027_01 | 0 | 0 | 0 | +0 |
| normalized_event_2027_02 | 0 | 0 | 0 | +0 |
| normalized_event_2027_03 | 0 | 0 | 0 | +0 |
| parse_result | 0 | 3,312 | 3,312 | +3,312 |
| parse_result_2026_10 | 0 | 0 | 0 | +0 |
| parse_result_2026_11 | 0 | 3,312 | 3,312 | +3,312 |
| parse_result_2026_12 | 0 | 0 | 0 | +0 |
| parse_result_2027_01 | 0 | 0 | 0 | +0 |
| parse_result_2027_02 | 0 | 0 | 0 | +0 |
| parse_result_2027_03 | 0 | 0 | 0 | +0 |
| parse_rule | 0 | 11 | 11 | +11 |
| raw_log | 0 | 3,311 | 3,311 | +3,311 |
| raw_log_2026_10 | 0 | 0 | 0 | +0 |
| raw_log_2026_11 | 0 | 3,311 | 3,311 | +3,311 |
| raw_log_2026_12 | 0 | 0 | 0 | +0 |
| raw_log_2027_01 | 0 | 0 | 0 | +0 |
| raw_log_2027_02 | 0 | 0 | 0 | +0 |
| raw_log_2027_03 | 0 | 0 | 0 | +0 |
| report | 0 | 6 | 6 | +6 |
| service_status | 1 | 5 | 5 | +4 |
| severity_override | 0 | 4 | 4 | +4 |
| stat_event_hourly | 0 | 1,082 | 1,082 | +1,082 |
| system_setting | 8 | 8 | 8 | +0 |
| threat_event | 0 | 19 | 19 | +19 |
| threat_event_link | 0 | 380 | 380 | +380 |
| upload_file | 0 | 3 | 3 | +3 |
| user_preference | 0 | 3 | 3 | +3 |

### 실행 명령

프로젝트 루트에서 실행했습니다. `/tmp` 결과 파일에는 접속 비밀번호나 관리자 해시를 포함하지 않습니다.

```bash
# 기존 구현·SQL·테스트 열람
rg --files database backend
cat database/import_dummy.py
cat backend/tests/test_api.py backend/tests/test_auth.py backend/tests/test_security.py backend/security.py backend/VALIDATION.md
cat dummy_data/README.md dummy_data/create-database.sql
rg -n '^(COPY public|    ADD CONSTRAINT)' dummy_data/siem_dummy_20261116.sql

# 리허설·적재·재실행 검증
.venv/bin/python database/append_dummy.py > /tmp/siem-dummy-preflight.json
.venv/bin/python database/append_dummy.py --apply > /tmp/siem-dummy-applied.json
.venv/bin/python database/append_dummy.py > /tmp/siem-dummy-repeat.json

# 각각 초기·수정 후·최종 실행 (초기 2회 실패 결과도 위에 기록)
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v

# 프론트 기존 필수 검사
cd frontend
npm run lint
npm run build
```

추가로 `PYTHONPATH=backend .venv/bin/python - <<'PY'` 인라인 스크립트에서 스키마·권한·FK·파티션·테이블 건수·기준 행 해시를 조회했습니다. `PYTHONPATH=backend:database:backend/tests .venv/bin/python - <<'PY'` 인라인 스크립트로 실제 public 로그인·대시보드 조회를 수행했습니다. `PYTHONPATH=backend:database .venv/bin/python - <<'PY'`에서 `unittest.mock.patch('append_dummy.read_dump', ...)`로 신규 감사 행과 존재하지 않는 수집 대상의 신규 위협 행을 주입하고 `run(apply=True)` 실패 후 public 전체 행 해시를 비교했습니다. 오류 상세는 `/tmp/siem-rollback-result.txt`, 최종 건수는 `/tmp/siem-dummy-final-counts.json`, 최종 unittest 출력은 `/tmp/siem-unittest-final.log`에 저장했습니다.

### 변경 파일 및 제외 작업

- `database/append_dummy.py`: 기존 데이터 보존형 적재기 추가.
- `backend/app.py`: 인증 정책 LIKE 조건 매개변수 처리 수정.
- `backend/tests/test_auth.py`: 응답의 비밀번호·해시 비노출 검사 정확도 수정.
- `backend/VALIDATION.md`: 이번 실행 결과, 충돌 차이, 오류, 전후 건수 기록.

기존 DB 삭제·초기화, DELETE·TRUNCATE·DROP 실행, 기존 기준 데이터 덮어쓰기, 신규 패키지 설치, `.env` 수정, Git 커밋·푸시는 수행하지 않았습니다.

---

검증일: 2026-11-16

## 이어서 진행한 세션의 재검증

AGENTS.md, 루트 README.md, 이 검증 기록, WBS_AUTH_IMPLEMENTATION.md를 먼저 확인한 후 아래 명령을 실제 실행했습니다.

| 항목 | 결과 |
| --- | --- |
| `.env` 준비 | 파일 존재 및 개별 DB 필수 설정 입력 확인. 값은 출력하지 않음. 접속 정보 유효성은 미확인 |
| `.env`를 읽는 `config.connect()` | `OperationalError: connection is bad: no error details available`로 연결 실패 |
| 로컬 소켓 생성·바인딩 점검 | `PermissionError(1, 'Operation not permitted')`. 소켓 생성 단계에서 차단 |
| 기존 public 테이블·행 수 확인 | DB 연결 실패로 확인 불가 |
| 더미 데이터 적재 | 기존 데이터 확인이 불가능하여 미실행. 삭제·초기화·덮어쓰기 없음 |
| 전체 unittest 재실행 | 19건 중 보안·API 8건 통과, 실제 DB 통합 11건 건너뜀. DB 검증 완료로 간주하지 않음 |
| `npm run lint` | 통과 |
| `npm run build` | 통과 |
| Flask 실행 | 소켓 생성 중 `PermissionError: [Errno 1] Operation not permitted`, 종료 코드 1 |
| Vite 실행 | `listen EPERM 127.0.0.1:5173`, 종료 코드 1 |
| Playwright 실행 | Chromium 실행 시 `libatk-1.0.so.0` 누락, 종료 코드 1. 화면 상호작용 및 스크린샷 검증 미완료 |

재실행 명령:

```bash
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v
(cd frontend && npm run lint && npm run build)
.venv/bin/python backend/app.py
(cd frontend && npm run dev -- --host 127.0.0.1)
.venv/bin/python backend/tests/browser_check.py
```

현재 세션은 샌드박스 권한 상승이 허용되지 않아 소켓 제한을 해제할 수 없습니다. 신규 Python·Node·OS 패키지는 설치하지 않았고 `.env`도 수정하지 않았습니다. 체크아웃에 Git 저장소 메타데이터가 없어 `git status` 확인은 불가능하며, 커밋·푸시는 실행하지 않았습니다.

남은 작업은 소켓 사용이 가능한 실행 환경에서 기존 DB 테이블·데이터를 먼저 조회하는 것입니다. public 스키마가 비어 있을 때만 기존 적재 스크립트를 실행하고, 테이블이 있으면 충돌 여부를 검토해야 합니다. 이후 실제 DB 통합 테스트 11건이 건너뜀 없이 통과하는지 확인하고, Chromium 시스템 의존성을 갖춘 환경에서 Flask·Vite 및 Playwright 검증을 다시 수행해야 합니다. 아래 복구 명령은 실행 절차이며 완료 결과가 아닙니다.

## 이전 세션 기록

- Python 컴파일: 통과.
- 프론트 npm run lint: 경고·오류 없이 통과.
- 프론트 npm run build: 통과.
- unittest 19건 중 보안 함수 3건·API 경계 5건 통과.
- 실제 PostgreSQL 인증 테스트 11건: DB 연결 불가로 건너뜀. 통과로 간주하지 않음.
- 실제 DB 더미 적재: 미실행. 접속 설정 작성과 로컬 소켓 사용이 필요함.
- Flask 실행: PermissionError [Errno 1] Operation not permitted.
- Vite 실행: listen EPERM 127.0.0.1:5173.
- Playwright 실행: Chromium 공유 라이브러리 누락으로 실패. libatk·libatk-bridge·libXcomposite·libXdamage·libXfixes·libXrandr·libgbm·libasound·libatspi가 필요함.
- 스크린샷과 실제 화면 상호작용 검증: 미완료.

## 환경 복구 후 검증

.env를 작성하고 소켓 사용을 허용한 환경에서 프로젝트 루트 기준:

```bash
.venv/bin/python database/import_dummy.py
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v
```

Flask 및 Vite를 각각 실행한 뒤:

```bash
.venv/bin/python backend/tests/browser_check.py
```

Chromium 시스템 의존성이 없는 Ubuntu 환경에서는 관리자 권한이 있는 다른 세션에서 다음 명령으로 필요한 OS 패키지를 설치할 수 있음:

```bash
sudo .venv/bin/python -m playwright install-deps chromium
```

이 시스템 패키지 설치 명령은 이번 작업 세션에서는 실행하지 않았음.

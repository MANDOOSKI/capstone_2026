# 2. 로그 수집 관리 기술 명세 (02_collect)

경보기 SIEM의 "2. 로그 수집 관리" 구현 명세다. 기능정의서 2차 No 25–54가 대상이다.

> 기준: 브랜치 `feature/collect`의 실제 코드. 설계 결정(Q1–Q13)과 코드가 다르면 코드를 기준으로 썼다.
> 경로는 `capstone/` 기준이다. 인증·가드·설정 원칙은 `01_auth.md`를 먼저 읽는다.
> 이 문서의 systemd 유닛 예시는 VM에서 실제 적용해 검증하지 않았다.
> VM에서 확인됐다고 전달받은 것: rsyslog 연동, 같은 원문 2건 모두 저장, `ensure_partitions(14)`가 DEFAULT의 행을 `raw_log_2028_01`로 이동, SIGTERM 종료 시 버퍼 저장, 재시작 중 보낸 로그가 rsyslog 디스크 큐를 거쳐 약 10초 안팎에 유실 없이 도착, 전체 테스트 244 passed / 1 skipped / 1 xfailed(skip·xfail은 파티션 함수 소유자 권한 관련). 이 문서를 쓰면서 직접 재실행하지는 않았다.

---

## 목차

1. [개요와 기능정의서 매핑](#1-개요와-기능정의서-매핑)
2. [구성 파일](#2-구성-파일)
3. [수집기 구조](#3-수집기-구조)
4. [API 명세](#4-api-명세)
5. [service_status 메시지 형식](#5-service_status-메시지-형식)
6. [테이블 사용과 기록 규칙](#6-테이블-사용과-기록-규칙)
7. [설정값 목록](#7-설정값-목록)
8. [운영](#8-운영)
9. [설계 근거](#9-설계-근거)
10. [알려진 한계](#10-알려진-한계)

---

## 1. 개요와 기능정의서 매핑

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
| 43–44 | 중복 로그 식별(원문·시각 기준) | `store.py` `insert_rows`, `framing.dedup_hash`. **업로드·REST에만 적용, Syslog는 적용하지 않음**(Q14, 6-3) |
| 45–47 | 수집 통계(대상별 건수, 기간) | `GET /api/collect/stats` |
| 48–49 | 수집 오류(대상, 시각, 원인, 메시지) | `GET /api/collect/errors` |
| 50–52 | 수집 이력(일시, 대상, 건수, 최신순) | `GET /api/collect/jobs` |
| 53–54 | 기간·대상 필터 | `from`, `to`, `target_id` 쿼리 |

명세 외 추가: 수집기 상태(heartbeat), 미등록 송신지 집계, cron 미리보기, 월 파티션 보장 함수, REST 내부 주소 차단(SSRF), 역할별 권한(대상 관리 ADMIN만).

---

## 2. 구성 파일

### 백엔드 (`backend/`)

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

### 프론트 (`frontend/src/`)

| 파일 | 역할 |
|---|---|
| `api.js` | `api(path, { form })`: `FormData`면 multipart로 보냄(Content-Type은 브라우저가 boundary와 함께 설정) |
| `pages/CollectPage.jsx` | 탭 3개(수집 대상 / 수집 상태 / 수집 이력), 업로드 버튼, cron 프리셋·미리보기. 역할에 따라 버튼·폼을 숨김(ADMIN: 대상 관리, ADMIN·ANALYST: 업로드, VIEWER: 조회만. 편의용이고 서버가 최종 검사) |

---

## 3. 수집기 구조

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

---

## 4. API 명세

모두 `/api` 아래이며 로그인이 필요하다(`01_auth.md`의 가드). 권한(Q15): **대상 등록·수정·삭제는 ADMIN만, 업로드는 ADMIN·ANALYST, 조회(목록, 상태, 통계, 오류, 이력, cron 미리보기)는 모든 로그인 사용자**.

### 4-1. 수집 대상 (기존 + 추가 검증)

`GET/POST /api/collect-targets`, `PUT/DELETE /api/collect-targets/<id>`는 기존 그대로다. **등록·수정·삭제는 ADMIN만**(`require_admin`, Q15): ANALYST·VIEWER는 403 `관리자(ADMIN)만 변경할 수 있습니다.`, 사용자 불명은 401. 목록 조회는 로그인한 모두가 가능하다. 추가된 검증:

| 조건 | 응답 |
|---|---|
| `REST_API`인데 `api_url`이 http/https 아님 | 400 `api_url은 http:// 또는 https:// 주소여야 합니다` |
| `REST_API`인데 `api_url`의 호스트가 **IP 리터럴**이고 내부 주소(loopback·사설·링크로컬·예약 등)인데 허용 목록(`REST_ALLOWED_PRIVATE`)에 없음 | 400 `내부망 주소는 허용 목록(REST_ALLOWED_PRIVATE)에 등록된 경우에만 사용할 수 있습니다` (도메인은 등록 시 판정하지 않고 수집기가 연결 직전에 판정) |
| `REST_API`인데 `collect_cron`이 비었거나 50자 초과, 형식 오류, **실행 시각이 없는 식**(`0 0 30 2 *`) | 400 `collect_cron 형식이 올바르지 않습니다 (예: 0 2 * * *)` |
| `api_credential_ref`가 `REST_TOKEN_PREFIX`(기본 `COLLECT_TOKEN_`) + 대문자·숫자·`_` 1~50자 형식이 아님 | 400 `인증 참조 이름은 COLLECT_TOKEN_으로 시작하는 대문자·숫자·_만 쓸 수 있습니다` (비우면 인증 없이 요청) |
| 활성 `SYSLOG` 대상이 같은 IP로 이미 있음 | 409 `이 IP로 등록된 Syslog 수집 대상이 이미 있습니다` (DB의 부분 유니크 인덱스 `uq_collect_target_syslog_ip`와 동시 등록 경합도 같은 409) |

`SYSLOG` 대상의 `syslog_port`가 비어 있으면 `system_setting`의 `collect.syslog_default_port`(514)를 채운다. 이 포트는 **안내용**이다. 수집기는 포트 하나(`SYSLOG_PORT`)만 열고 대상별 포트로 구분하지 않는다.

### 4-2. POST /api/collect-targets/<target_id>/uploads (No 41–42)

파일 업로드 접수. `multipart/form-data`, 필드 이름 `file`.

```
curl -b cookies.txt -H 'Origin: http://192.168.56.151:31345' \
     -F file=@auth.log http://192.168.56.151:31345/api/collect-targets/3/uploads
```

성공 202:

```json
{ "job_id": 12, "file_id": 5, "status": "RUNNING", "retry": false }
```

웹은 파일을 저장하고 작업(`collect_job`, `MANUAL`, `FILE_UPLOAD`, `RUNNING`)만 만든다. 적재는 수집기가 한다. 수집기가 꺼져 있으면 작업은 `RUNNING`으로 남는다(10장).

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

### 4-3. GET /api/collect/status (No 45)

```json
{
  "collector": {
    "status": "UP",
    "last_heartbeat_at": "2026-11-29T13:20:11.100Z",
    "alive": true,
    "message": { "...": "5장 참고" }
  },
  "stale_sec": 30
}
```

`alive`는 서버 시각 기준 `now() - last_heartbeat_at <= collect.heartbeat_stale_sec`이다. 수집기 행이 없으면 `status: null`, `alive: false`, `message: {}`. 화면은 `alive`가 false면 "중지"로 표시한다(`status`가 `UP`으로 남아 있어도).

### 4-4. GET /api/collect/stats (No 46–47)

쿼리: `from`, `to` (`YYYY-MM-DD`, KST 날짜, 종료일 당일 포함). 생략하면 **오늘**(KST). 형식 오류·시작>종료는 400.

```json
[
  { "target_id": 3, "name": "web-01", "collect_method": "SYSLOG", "last_collected_at": "2026-11-29T13:19:58.000Z",
    "job_count": 2, "collected_count": 1520, "duplicate_count": 14 }
]
```

삭제되지 않은 모든 대상이 나온다(작업이 없으면 0). 건수는 기간 안에 **시작한 작업**(`collect_job.started_at`)의 합계다(10장).

### 4-5. GET /api/collect/errors (No 48–49), GET /api/collect/jobs (No 50–54)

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

### 4-6. GET /api/collect/cron-preview

`?expr=<cron>` → 다음 실행 시각 3개(KST, 분 단위 ISO). 형식 오류·비어 있음·50자 초과·실행 시각이 없는 식은 400 `collect_cron 형식이 올바르지 않습니다 (예: 0 2 * * *)`(대상 등록과 같은 검사 함수 `cron_error`).

```json
{ "next": ["2026-11-29T22:15+09:00", "2026-11-29T22:20+09:00", "2026-11-29T22:25+09:00"] }
```

### 4-7. 상태코드 요약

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

---

## 5. service_status 메시지 형식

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

---

## 6. 테이블 사용과 기록 규칙

DDL은 `02_log_collect.sql`, `04_...`, `07_collect.sql`에 있다.

### 6-1. collect_job (TB_08)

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

### 6-2. raw_log (TB_09)

| 컬럼 | 값 |
|---|---|
| `received_at` | 수집기가 받은 시각(UTC). Syslog는 수신 시각, REST는 실행 시작 시각, 업로드는 처리 시작 시각 |
| `target_id`, `job_id`, `log_type_code` | 대상, 작업, 대상의 로그 유형 |
| `sender_ip` | Syslog는 출발지 IP, REST·업로드는 NULL |
| `raw_message` | 원문. REST는 항목 하나를 `json.dumps`한 문자열, 업로드는 빈 줄을 뺀 한 줄 |
| `dedup_hash` | 원문 문자열의 SHA-256 hex |

월 파티션이 없는 시각의 행은 `raw_log_default`에 들어간다(INSERT 실패 방지). 07의 `ensure_partitions(months_ahead)`가 이번 달부터 N개월 뒤까지 월 파티션을 만들고, DEFAULT에 이미 쌓인 해당 월 행은 새 파티션으로 옮긴다. 소유자 롤로 실행한다: `SELECT ensure_partitions(2);` (07 적용 시 한 번 실행됨). 정기 실행 타이머는 설치 단계에서 붙인다.

### 6-3. 중복 제거 규칙 (No 43–44, Q14)

| 경로 | 중복 제거 |
|---|---|
| **Syslog** | **적용하지 않는다.** 같은 원문도 모두 저장한다. 구간 작업의 `duplicate_count`는 항상 0 |
| REST API | 적용 |
| 파일 업로드 | 줄 단위로 적용. 파일 전체의 중복은 별도로 막는다(4-2) |

적용하는 경로의 기준: **같은 `target_id`에서 같은 `dedup_hash`가 `collect.dedup_window_min`(기본 10)분 안에** 이미 `raw_log`에 있거나 같은 묶음 안에 먼저 나왔으면 중복이다. 저장하지 않고 `collect_job.duplicate_count`를 올린다. 묶음은 `COLLECT_BATCH_SIZE`건씩 나눠 검사한다.

**Syslog에 적용하지 않는 이유**: 초 단위 시각만 남기는 장비에서는 같은 초에 실제로 반복된 사건(예: 1초 안의 로그인 실패 두 번)의 원문이 똑같다. 하나로 합치면 반복 행위 탐지(임계 횟수)가 실제보다 적게 센다. 전송 재시도로 인한 중복 가능성보다 탐지 정확도를 우선했다. 해시는 계산해 저장해 두므로 나중에 분석에서 같은 원문을 묶어 볼 수 있다. 같은 원문 2건이 모두 저장됨을 VM에서 확인했다고 전달받았다.

### 6-4. upload_file (TB_07)

`original_name`, `stored_path`(절대 경로), `file_size`, `sha256`(유니크 인덱스 `uq_upload_file_sha256`), `encoding`(수집기가 `UTF-8` 또는 `CP949`로 채움, 감지 실패 시 NULL), `uploaded_by`.
수집기는 `stored_path`가 `UPLOAD_DIR` 안(실경로 기준)일 때만 읽는다.

### 6-5. 기타

- `collect_target.last_collected_at`: 로그를 저장할 때 갱신.
- `collect_target.api_credential_ref`: REST 토큰의 **환경변수 이름**. 토큰 원문은 DB에 두지 않는다. 이름은 `REST_TOKEN_PREFIX`(기본 `COLLECT_TOKEN_`)로 시작하고 대문자·숫자·`_` 1~50자여야 한다(`re.fullmatch`). 웹 등록 검증과 수집기가 같은 규칙이라, `DB_PASSWORD`·`SECRET_KEY` 같은 앱 환경변수는 참조할 수 없다. 규칙에 맞지 않으면 `인증 참조 이름 형식 오류`.
- 감사 로그(`admin_audit_log`): 대상 CRUD(기존), 업로드(`CREATE`). 수집기 자체는 기록하지 않는다.

---

## 7. 설정값 목록

원칙은 `01_auth.md` 12장과 같다. 관리자가 바꿀 값은 `system_setting`, 설치 환경 값은 `.env`(기본값은 `config.py`)다.

### 7-1. system_setting 키

| 키 | 기본값 | 쓰임 | 반영 시점 |
|---|---|---|---|
| `collect.syslog_job_window_min` | 60 | Syslog 이력 구간(분, 1~1440) | 저장 주기마다 읽음, 현재 구간 종료 후 적용 |
| `collect.dedup_window_min` | 10 | 중복으로 보는 시간(분). **업로드·REST에만 적용**(Syslog는 중복 제거 안 함) | 다음 저장부터 (설정 캐시 `SETTINGS_CACHE_SEC`) |
| `collect.target_refresh_sec` | 10 | 수집기가 대상 목록·REST 일정을 다시 읽는 주기(초) | 설정 캐시 후 |
| `collect.heartbeat_sec` | 10 | 수집기 상태 갱신 주기(초) | 설정 캐시 후 |
| `collect.heartbeat_stale_sec` | 30 | 이 시간 넘게 갱신이 없으면 화면에서 "중지" | 웹 설정 캐시 후 |
| `collect.syslog_default_port` | 514 | Syslog 대상 포트 기본값(안내용, 06에서 시드) | 설정 캐시 후 |

수집기는 별도 프로세스라 설정 캐시가 웹과 따로 있다. 바꾼 값은 각 프로세스에서 최대 `SETTINGS_CACHE_SEC`(기본 60)초 뒤 반영된다.

### 7-2. 환경변수

| 변수 | 기본값 | 쓰임 |
|---|---|---|
| `SYSLOG_BIND` | `0.0.0.0` | 수신 주소 |
| `SYSLOG_PORT` | `5514` | UDP·TCP 공용 포트. 514는 특권 포트(8장) |
| `SYSLOG_MAX_MESSAGE_BYTES` | `8192` | 메시지 최대 길이, 초과분 절단 |
| `SYSLOG_MAX_TCP_CONN` | `100` | TCP 동시 연결 상한, 초과 연결은 즉시 끊고 오류로 집계 |
| `SYSLOG_MAX_TCP_CONN_PER_IP` | `4` | 송신 IP 하나의 TCP 동시 연결 상한(한 IP가 슬롯을 독차지하지 못하게) |
| `SYSLOG_TCP_IDLE_SEC` | `60` | 유휴 TCP 연결을 끊는 시간 (이전 기본값 300에서 변경) |
| `COLLECT_UNKNOWN_MAX` | `1000` | 미등록 송신지 추적 항목 수 상한(오래된 것부터 제거) |
| `COLLECT_FLUSH_SEC` | `1` | 저장 주기(초). 소켓 타임아웃·종료 확인 주기도 겸함 |
| `COLLECT_BATCH_SIZE` | `500` | 한 번에 저장하는 최대 건수. 버퍼가 이만큼 차면 즉시 저장 |
| `COLLECT_BUFFER_MAX` | `100000` | DB 장애 중 메모리에 쌓을 최대 건수, 초과 시 버림 |
| `COLLECT_BUFFER_MAX_BYTES` | `134217728` | 버퍼 원문 바이트 합계 상한(128MB). 초과 시 버리고 `buffer_dropped`로 집계 |
| `REST_TIMEOUT_SEC` | `10` | REST 응답 시간 제한 |
| `REST_MAX_RESPONSE_BYTES` | `10485760` | REST 응답 최대 크기(10MB) |
| `REST_TOTAL_TIMEOUT_SEC` | `30` | REST 요청 하나의 전체 시간 상한. `REST_TIMEOUT_SEC`는 소켓 읽기 1회 기준이라 조금씩 느리게 보내는 서버를 막지 못해 추가 |
| `REST_TOKEN_PREFIX` | `COLLECT_TOKEN_` | `api_credential_ref`로 쓸 수 있는 환경변수 이름 접두사 (웹·수집기 공통) |
| `REST_ALLOWED_PRIVATE` | (빈 값=예외 없음) | REST 수집에서 예외로 허용할 내부 주소. 쉼표 구분, 항목은 `IP:포트`, `[IPv6]:포트`, CIDR(포트 무관). 개발 VM `.env`: `127.0.0.1:18080` |
| `UPLOAD_POLL_SEC` | `2` | 수집기가 업로드 작업을 확인하는 주기 |
| `UPLOAD_MAX_BYTES` | `52428800` | 업로드 최대 크기(50MB). 웹 |
| `UPLOAD_DIR` | `backend/instance/uploads` | 업로드 저장 디렉터리. 웹·수집기가 **같은 경로**를 봐야 함 |
| `UPLOAD_MIN_FREE_BYTES` | `1073741824` | 저장 후에도 디스크에 남아야 하는 최소 공간(1GB). 부족하면 507 |
| (REST 토큰) | - | 대상의 `api_credential_ref`와 같은 이름의 변수. 이름은 `REST_TOKEN_PREFIX`로 시작해야 함. 예: `COLLECT_TOKEN_FAKE_API=abc123` |

수집기 환경변수는 모두 **재시작해야** 반영된다. 웹과 수집기가 같은 `.env`를 읽는다.

---

## 8. 운영

### 8-1. 수집 대상 등록 전제

- Syslog: 송신 장비의 IP로 `SYSLOG` 대상을 등록하고 활성으로 둔다. 같은 IP의 활성 Syslog 대상은 하나뿐이다. 프로토콜은 `UDP`/`TCP`(`TLS`는 오류 기록만).
- 같은 VM의 rsyslog가 보낸다면 수집기가 보는 송신 IP는 `127.0.0.1`이다.

### 8-2. 수집기 실행·종료

```
user@vm:~/바탕화면/capstone/backend$ .venv/bin/python -m collector
```

수집기 로그를 파일로 남길 때(`python -m collector >> collector.log 2>&1`)는 파일을 셸이 만들므로 `chmod 600 collector.log`로 소유자만 읽게 한다. 종료는 `Ctrl+C` 또는 `SIGTERM`. 남은 버퍼를 저장하고 `service_status`를 `DOWN`으로 남긴 뒤 끝난다. 포트를 열 수 없으면(`OSError`) 로그를 남기고 종료 코드 1로 끝난다. 개발 기본 포트는 5514다.

### 8-3. 포트 514와 systemd 예시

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

### 8-4. rsyslog 송신 설정 (Ubuntu/RHEL 공통)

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

### 8-5. 테스트 도구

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

### 8-6. DB 적용

```
user@vm:~/바탕화면/capstone/backend/database$ ./init_db.sh siren_db 07 99
```

07은 여러 번 실행해도 안전하다. `ensure_partitions`는 `search_path`를 `public, pg_temp`로 고정하고 PUBLIC의 실행 권한을 회수했으므로 소유자 롤로 실행한다. 새 DEFAULT 파티션 권한 때문에 07 뒤에 99를 다시 실행한다. 의존성: `pip install -r requirements.txt`(`croniter` 포함).

---

## 9. 설계 근거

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

## 10. 알려진 한계

1. **UDP 출발지 IP는 위조할 수 있다.** IP로 대상을 식별하므로 위조된 패킷이 등록된 대상의 로그로 저장될 수 있다. 신뢰 구간(내부망, 방화벽)에서만 받아야 한다.
2. **UDP는 유실될 수 있다.** 수신 버퍼가 차거나 수집기가 꺼져 있으면 사라진다. 유실을 막으려면 송신 측 TCP + 디스크 큐(8-4)를 쓴다.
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
13. 수집 테스트는 `backend/tests/test_collect_{pure,syslog,rest,api,hardening,policy}.py`에 있다(전달받은 전체 결과: 244 passed / 1 skipped / 1 xfailed, skip·xfail은 파티션 함수 소유자 권한 관련). 이 문서 작성 중에는 실행하지 않았다.
14. **Syslog는 중복을 제거하지 않는다**(Q14). 송신 쪽 재전송(rsyslog 디스크 큐 재연결 등)으로 같은 줄이 두 번 들어올 수 있고, 수집 단계에서는 구분하지 않는다.
15. **TCP 재연결은 같은 로그를 다시 보낼 수 있다.** 수집기 재시작 중 쌓인 로그는 큐에서 한꺼번에(약 10초 안팎 뒤) 들어온다.

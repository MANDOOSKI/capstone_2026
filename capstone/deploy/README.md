# SIREN SIEM 설치

지원 OS: **Ubuntu 22.04**, **Rocky Linux 9**. 인터넷 없이 번들(`siren-<버전>-<os>.tar.gz`) 하나로 설치합니다.

## 설치

```bash
sha256sum -c siren-<버전>-<os>.tar.gz.sha256                 # 해시 확인 (별도 경로로 받은 값과 비교)
sudo tar -xzf siren-<버전>-<os>.tar.gz -C /root              # 위치는 어디든 됨, /root 권장
#   Rocky minimal 처럼 tar 가 없으면: sudo python3 -m tarfile -e siren-<버전>-<os>.tar.gz /root/
sudo /root/siren-<버전>-<os>/install.sh                      # 대화형 ([1/9]~[9/9] 단계 표시)
sudo /root/siren-<버전>-<os>/install.sh --config answers.env # 답변 파일 (예: deploy/answers.env.example)
```

- 설치 로그는 설치기가 직접 `/var/log/siren-install.log` (0600) 에 남깁니다. `sudo ./install.sh | tee ...` 처럼
  파이프로 받지 마세요 (sudo 가 터미널 모드를 바꿔 출력 줄이 깨집니다).
- **서버 시각을 먼저 확인하세요** (`timedatectl`). 인터넷이 없으면 NTP 로 맞춰지지 않고, 시각이 틀리면 탐지 시간창이 어긋납니다.
- 웹 관리자를 설치 뒤에 만들려면 `SIREN_ADMIN_LATER=yes` 로 설치하고 `sudo /opt/siren/deploy/create-admin.sh admin`.
- 질문의 기본값 중 웹 접속 이름(호스트명)과 인증서 IP(첫 IP)는 서버마다 다르고, 나머지는 고정값입니다.

- **번들 파일(`.tar.gz`)의 해시는 배포 측에서 별도 경로(메일 · 문서 등)로 받아 먼저 확인하세요.** 번들 안의
  `SHA256SUMS` 는 압축을 푼 파일이 번들과 같은지만 확인합니다 (설치기는 번들을 root 전용 임시 디렉터리에 복사해
  `SHA256SUMS` 검증 + 목록에 없는 파일 · 링크가 없는지 확인한 뒤 그 복사본만 씁니다).
- **비밀번호는 답변 파일에 넣지 않습니다.** 앱 DB 롤 비밀번호는 자동으로 만들어 `/etc/siren/siren.env` 에만 둡니다.
  원격 DB 관리자 · 첫 웹 관리자 비밀번호는 설치 중에 묻거나(화면에 표시 안 함) 환경변수로 줍니다:
  `SIREN_DB_ADMIN_PASSWORD` · `SIREN_ADMIN_PASSWORD`

### DB 모드

| 모드 | 내용 |
|---|---|
| `local` | 번들의 PostgreSQL(Ubuntu 14 · Rocky 15)을 설치하거나 이미 있는 것을 씁니다. Rocky 는 `initdb` 후 127.0.0.1 접속을 비밀번호(scram)로 바꿉니다. |
| `remote` | 이 서버에는 psql 클라이언트만 설치합니다. DB 서버 주소 · 포트 · 관리자 롤을 받아 DB · 롤(`siren_db` 소유자, `siren_app` 앱)을 만들고 스키마를 적용합니다. |

스키마는 `backend/database/init_db.sh` 로 적용합니다 (`SIREN_PSQL` 로 접속 명령만 바꿈). public 스키마의 CREATE 권한은 PUBLIC 에서 회수합니다.

## 설치되는 것

| 경로 | 내용 |
|---|---|
| `/opt/siren/app` · `/opt/siren/venv` | 프로그램 (root 소유, 읽기 전용) |
| `/etc/siren/siren.env` | 설정 · DB 비밀번호 · SECRET_KEY (**0600 root**. systemd 가 root 로 읽어 서비스에 넘기므로 siren 사용자가 파일을 읽을 필요가 없다) |
| `/etc/siren/tls/` | HTTPS 인증서 (자체 서명 또는 가진 인증서) |
| `/var/lib/siren/uploads` | 업로드 (siren 사용자) |
| `/var/backups/siren` | 업그레이드 전 DB 백업 (root 0700) |
| systemd | `siren-web`(gunicorn 127.0.0.1:31345) · `siren-collector`(Syslog 514) · `siren-parser` · `siren-detector` · `siren-partitions.timer`(매일 다음 달 파티션) |
| nginx | 80 → 443, 정적 화면 + `/api/` 프록시 |
| rsyslog | `/etc/rsyslog.d/90-siren.conf`: 이 서버의 인증 로그를 수집기로 (자체 기록 `siren` · 원격에서 온 줄은 보내지 않음) |

파티션 타이머는 소유자 비밀번호를 따로 두지 않습니다. `14_ops.sql` 의 `ensure_partitions_ahead()`(SECURITY DEFINER, 인자 없음 = 2개월 고정)를 앱 롤이 부릅니다.

## 업그레이드

```bash
sudo ./install.sh --upgrade
```

서비스 중지 → DB 관리자 권한으로 `pg_dump` 백업(`/var/backups/siren/<시각>.dump`) → 프로그램 · 가상환경 교체
(이전 것은 `*.prev`) → 다시 실행해도 안전한 SQL(06–16, 99)만 적용 → 시작. 교체 뒤 실패하면 이전 프로그램으로 되돌리고
서비스를 다시 시작합니다 (DB 는 백업에서 수동 복원). 01 · 02 · 04 · 05 는 처음 설치 때만 적용됩니다.
그 파일의 테이블을 바꾸는 변경은 새 번호의 SQL 파일(멱등)로 추가해야 합니다.
웹(로그 조회 › 변환 결과 › 파싱 규칙)에서 만들거나 고친 파싱 규칙은 업그레이드 때 덮어쓰지 않습니다.

## IDS(Suricata) 경보 받기

`15_suricata.sql` 이 파싱 규칙 `Suricata 경보` 와 탐지 규칙 `IDS 고위험 경보` · `IDS 경보 반복` 을 넣습니다 (설치 · 업그레이드 때 자동 적용).
센서 쪽은 경보를 Syslog 한 줄로 **센서 → SIEM 한 방향(TCP 514)** 으로 보냅니다. SIEM 이 센서에 접속하지 않습니다.

1. Suricata `outputs` 의 `- syslog:` 를 `enabled: yes`, `facility: local5` 로 (eve.json 은 쓰지 않음)
2. 센서 rsyslog: `local5.* action(type="omfwd" target="<SIEM IP>" port="514" protocol="tcp" queue.type="LinkedList" queue.filename="siren_fwd" queue.saveOnShutdown="on" action.resumeRetryCount="-1")`
3. SIEM 웹 **수집 대상** 에 센서 IP(보내는 쪽)를 SYSLOG / TCP / 514 로 등록. 미등록 IP 는 받지 않습니다.

자세한 내용은 `docs/SIEM_기술명세.md` 9.16.

## 방화벽(OPNsense · pfSense) 차단 로그 받기

`16_opnsense.sql` 이 `filterlog` 차단 · 거부 줄을 `fw_blocked` 이벤트로 받는 파싱 규칙과 탐지 규칙 `방화벽 차단 반복` · `관리 포트 접근 차단` 을 넣습니다 (설치 · 업그레이드 때 자동 적용).

1. OPNsense **System › Settings › Logging › Remote**: Transport `TCP(4)`, Applications `filter`, Hostname `<SIEM IP>`, Port `514`
2. 남길 방화벽 규칙의 **Log** 옵션을 켭니다 (통과 줄은 일반 syslog 로만 남습니다)
3. SIEM 웹 **수집 대상** 에 방화벽의 관리망 IP 를 SYSLOG / TCP / 514 로 등록

자세한 내용은 `docs/SIEM_기술명세.md` 9.17.

## 제거

```bash
sudo /opt/siren/deploy/uninstall.sh           # 프로그램만 (DB · /etc/siren · /var/lib/siren 남김)
sudo /opt/siren/deploy/uninstall.sh --purge   # DB · 롤 · 설정 · 데이터 · 사용자까지 (DB 이름을 입력해 확인)
```

## 알려진 한계

- **로컬 syslog 위조**: 이 서버의 로컬 사용자는 누구나 `logger` 나 127.0.0.1:514 로 가짜 인증 로그를 보낼 수 있습니다.
  rsyslog 설정은 원격에서 온 줄과 SIEM 자체 기록(`siren`) 이름의 줄은 보내지 않지만, 로컬 사용자 자체는 막을 수 없습니다.
  SIEM 서버에는 관리자만 로그인하게 하세요.
- 웹 워커가 여러 개면 화면 캐시 · 동시 실행 상한(대시보드 · 보고서)은 워커마다 따로입니다.

## 확인

설치가 끝나면 서비스 상태, `https://127.0.0.1/api/health`, 그리고 `logger` 시험 로그가 rsyslog → 수집기 → `raw_log` 까지
들어오는지 확인합니다. 로그: `journalctl -u siren-web -u siren-collector -u siren-parser -u siren-detector`

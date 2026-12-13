"""normalized_event · raw_log 조회 (파티션 테이블이라 복합 PK · 파티션 키 조건을 직접 다룬다).

기능-테이블 매핑 '탐지 실행 · 결과': R normalized_event, U normalized_event(severity).
"""

COLUMNS = """
    event_id, event_time, raw_log_id, raw_received_at, target_id, log_type_code, event_type_code,
    host(source_ip) AS source_ip, host(dest_ip) AS dest_ip, dest_port, user_account, host_name,
    severity, extra
"""
# 탐지 조건 필드 message 용 원문. 파티션 키(received_at)까지 맞춰 PK 로 한 건만 찾는다
MESSAGE_COLUMN = """,
    (SELECT r.raw_message FROM raw_log r
      WHERE r.raw_log_id = normalized_event.raw_log_id AND r.received_at = normalized_event.raw_received_at) AS message
"""


def find_after(conn, last_event_id, limit, lag_sec=0, with_message=False):
    """탐지 엔진: 마지막 처리 ID 이후의 신규 이벤트 (event_id 는 단일 시퀀스라 파티션과 무관하게 증가).

    영역5 보강 M3: 번호는 INSERT 때 받지만 커밋은 늦을 수 있어, 더 큰 번호를 먼저 처리하면 낮은 번호를 영영 건너뛴다.
    보안점검(커서 건너뜀): 번호순으로 이어진 앞부분만 돌려준다 — 처음으로 '아직 준비 안 된' 행에서 멈춘다.
    준비 = 만든 지 lag_sec 초 지남(created_at = 트랜잭션 시작 시각) AND 그 행을 쓴 트랜잭션이 지금 실행 중인
    모든 트랜잭션보다 오래됨(xmin 이 스냅샷 xmin 보다 앞섬 → 그 행보다 먼저 시작한 미커밋 트랜잭션이 없음).
    xid 비교는 age()(현재 xid 기준 모듈러 거리)로 해 32비트 xid 랩어라운드에도 맞다 (xid8 → xid 는 하위 32비트).
    """
    rows = conn.execute(
        f"""SELECT {COLUMNS}{MESSAGE_COLUMN if with_message else ""},
                   created_at < now() - make_interval(secs => %s)
                   AND (age(xmin) > age((pg_snapshot_xmin(pg_current_snapshot())::text::numeric %% 4294967296)::text::xid)
                        OR age(xmin) < 0) AS ready  -- 2^31 xid 넘게 오래된 행은 age 가 음수로 돌아간다 → 오래된 것
              FROM normalized_event
             WHERE event_id > %s
             ORDER BY event_id LIMIT %s""",
        (lag_sec, last_event_id, limit)).fetchall()
    ready = []
    for r in rows:
        if not r.pop("ready"):
            break
        ready.append(r)
    return ready


def cursor_since(conn, since):
    """기동 시 처리 시작 위치: 이 시각 이후 이벤트 중 가장 작은 ID - 1. 없으면 현재 최대 ID."""
    row = conn.execute("SELECT min(event_id) AS v FROM normalized_event WHERE event_time >= %s", (since,)).fetchone()
    if row["v"] is not None:
        return row["v"] - 1
    row = conn.execute("SELECT max(event_id) AS v FROM normalized_event").fetchone()
    return row["v"] or 0


def _window_where(start, end, event_type_code, log_type_code, group_by, sample):
    """find_in_window · count_in_window 공통 WHERE.

    그룹 키 형식(services.detect.CompiledRule.group_key)과 같게: SOURCE_IP = 출발지 IP, USER_ACCOUNT = 계정 + 호스트,
    TARGET = 호스트명(없으면 수집 대상). 키가 NULL 인 이벤트는 호출하는 쪽에서 이미 뺐다.
    """
    sql = " WHERE event_time BETWEEN %s AND %s"
    args = [start, end]
    if event_type_code is not None:
        sql += " AND event_type_code = %s"
        args.append(event_type_code)
    if log_type_code is not None:
        sql += " AND log_type_code = %s"
        args.append(log_type_code)
    if sample is not None:  # 영역5 보강 M1: 그룹 키 조건 (인덱스 ix_event_src_ip · ix_event_user 사용)
        if group_by == "SOURCE_IP":
            sql += " AND source_ip = %s::inet"
            args.append(sample["source_ip"])
        elif group_by == "USER_ACCOUNT":
            sql += " AND user_account = %s AND host_name IS NOT DISTINCT FROM %s"
            args += [sample["user_account"], sample["host_name"]]
        elif group_by == "TARGET":
            if sample["host_name"] is not None:
                sql += " AND host_name = %s"
                args.append(sample["host_name"])
            else:
                sql += " AND host_name IS NULL AND target_id = %s"
                args.append(sample["target_id"])
    return sql, args


def count_in_window(conn, start, end, event_type_code, log_type_code, group_by=None, sample=None):
    """보안점검(창 전체 읽기): 창 안 이벤트 수 · 가장 이른 시각을 SQL 로만 센다 (조건 · 예외 없는 규칙용)."""
    where, args = _window_where(start, end, event_type_code, log_type_code, group_by, sample)
    return conn.execute(f"SELECT count(*) AS n, min(event_time) AS first FROM normalized_event{where}", args).fetchone()


def find_in_window(conn, start, end, event_type_code, log_type_code, group_by=None, sample=None, limit=None,
                   with_message=False):
    """반복 행위 탐지: 시간 창 안의 이벤트 (최근순, limit 건까지). 이벤트 유형 · 로그 유형이 지정된 경우만 조건에 넣는다.

    영역5 보강 M1: group_by · sample(그룹 키를 만든 이벤트 1건)이 있으면 그 그룹의 이벤트만 읽는다.
    보안점검(창 전체 읽기): limit 로 읽는 행 수 상한.
    """
    where, args = _window_where(start, end, event_type_code, log_type_code, group_by, sample)
    cols = COLUMNS + (MESSAGE_COLUMN if with_message else "")
    return conn.execute(f"SELECT {cols} FROM normalized_event{where} ORDER BY event_time DESC, event_id DESC LIMIT %s",
                        [*args, limit]).fetchall()


def update_severity(conn, event_id, event_time, severity):
    """탐지된 이벤트에 위협 이벤트 등급 반영 (명세서: 검색용 반영 값)."""
    conn.execute("UPDATE normalized_event SET severity = %s WHERE event_id = %s AND event_time = %s",
                 (severity, event_id, event_time))


def related_logs(conn, threat_id, limit):
    """위협 이벤트의 관련 로그 원문 (최근순). threat_event_link → normalized_event → raw_log"""
    return conn.execute(
        """
        SELECT l.event_id, l.event_time, ne.event_type_code, ne.host_name,
               host(ne.source_ip) AS source_ip, ne.user_account, r.raw_message
          FROM threat_event_link l
          JOIN normalized_event ne ON ne.event_id = l.event_id AND ne.event_time = l.event_time
          LEFT JOIN raw_log r ON r.raw_log_id = ne.raw_log_id AND r.received_at = ne.raw_received_at
         WHERE l.threat_id = %s
         ORDER BY l.event_time DESC
         LIMIT %s
        """, (threat_id, limit)).fetchall()


def count_purged_links(conn, threat_id):
    """영역 8: 연결은 남았지만 보관 기간 정리로 정규화 이벤트가 지워진 근거 수."""
    return conn.execute(
        """
        SELECT count(*) AS n FROM threat_event_link l
         WHERE l.threat_id = %s AND NOT EXISTS (SELECT 1 FROM normalized_event ne
                                                  WHERE ne.event_id = l.event_id AND ne.event_time = l.event_time)
        """, (threat_id,)).fetchone()["n"]


def count_links(conn, threat_id):
    return conn.execute("SELECT count(*) AS n FROM threat_event_link WHERE threat_id = %s",
                        (threat_id,)).fetchone()["n"]

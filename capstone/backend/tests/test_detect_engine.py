"""탐지 엔진 (services/detect.py) — siren_test 에서 테스트 규칙만 켜고 실행한다 (detectsupport.env)."""
import time
from datetime import datetime, timedelta

import pytest

from conftest import mk_target, setting, uniq_ip
from database.db import connect
from detectsupport import UTC, alert_of, env, cur, ev, mk_rule, override, threats_of, uid  # noqa: F401
from services import detect, threats


def run(cfg):
    return detect.run_once(cfg)


def cursor_id(db):
    return db.execute("SELECT last_id FROM parse_cursor WHERE name = 'detector'").fetchone()['last_id']


@pytest.fixture
def tgt(db):
    return mk_target(db, active=False)


# ───────── 임계 · 억제 · 커서 ─────────

def test_threshold_fires_once_when_count_exceeds(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=3), uniq_ip()
    for _ in range(3):
        ev(db, tgt, source_ip=ip)
    assert run(cfg)['created'] == 0                      # 3건 = 임계값 (초과 아님) -> 탐지 없음
    ev(db, tgt, source_ip=ip)
    r = run(cfg)
    assert r['created'] == 1 and r['skipped'] is False
    (t,) = threats_of(db, rid)
    assert t['group_key'] == ip and t['event_count'] == 4 and t['severity'] == 'HIGH'
    a = alert_of(db, t['threat_id'])
    assert a['status'] == 'NEW' and a['severity'] == 'HIGH'
    assert run(cfg)['created'] == 0                      # 재실행 -> 새 이벤트 없음
    assert len(threats_of(db, rid)) == 1


def test_other_group_not_mixed(env, db, cfg, tgt):
    rid = mk_rule(db, count=3)
    for _ in range(2):                                    # 서로 다른 IP 2개씩 = 합쳐서 4건이어도 탐지 없음
        ev(db, tgt, source_ip=uniq_ip())
        ev(db, tgt, source_ip=uniq_ip())
    assert run(cfg)['created'] == 0 and threats_of(db, rid) == []


@pytest.mark.parametrize('suppress,expected', [(120, 1), (0, 2)])
def test_suppression(env, db, cfg, tgt, suppress, expected):
    rid, ip = mk_rule(db, count=1, suppress=suppress), uniq_ip()
    base = datetime.now(UTC) - timedelta(seconds=40)
    for i in (0, 1):
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    for i in (10, 11):                                    # 다음 회차, 억제 시간 안
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    run(cfg)
    ts = threats_of(db, rid)
    assert len(ts) == expected and all(alert_of(db, t['threat_id']) for t in ts)
    assert ts[0]['event_count'] == (4 if suppress else 2)  # 억제 시간 안이면 기존 위협에 붙고, 0 이면 예전처럼 따로


def test_cursor_advances_and_persists(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=1), uniq_ip()
    ids = [ev(db, tgt, source_ip=ip) for _ in range(2)]
    r = run(cfg)
    assert r['processed'] == 2 and r['created'] == 1 and r['last_event_id'] == ids[-1]
    assert cursor_id(db) == ids[-1]
    r2 = run(cfg)                                         # 새 엔진 인스턴스 = 재시작
    assert r2['processed'] == 0 and r2['created'] == 0 and r2['last_event_id'] is None
    assert cursor_id(db) == ids[-1] and len(threats_of(db, rid)) == 1


def test_cursor_lag_excludes_fresh_events(env, db, cfg, tgt):
    lag = int(setting('detect.cursor_lag_sec'))
    mk_rule(db, count=1)
    ip = uniq_ip()
    before = cursor_id(db)
    ev(db, tgt, source_ip=ip, age=0)
    ev(db, tgt, source_ip=ip, age=0)
    r = run(cfg)
    assert r['processed'] == 0 and cursor_id(db) == before          # 아직 lag 초가 안 지남
    db.execute("UPDATE normalized_event SET created_at = now() - make_interval(secs => %s) WHERE source_ip = %s::inet",
               (lag + 5, ip))
    r = run(cfg)
    assert r['processed'] == 2 and r['created'] == 1


def test_advisory_lock_makes_second_engine_skip(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=1), uniq_ip()
    ev(db, tgt, source_ip=ip)
    ev(db, tgt, source_ip=ip)
    key = int(setting('detect.advisory_lock_key'))
    holder = connect(cfg)
    try:
        assert holder.execute('SELECT pg_try_advisory_xact_lock(%s) AS ok', (key,)).fetchone()['ok']
        r = run(cfg)
        assert r == {'processed': 0, 'created': 0, 'last_event_id': None, 'skipped': True}
        assert threats_of(db, rid) == []
    finally:
        holder.rollback()
        holder.close()
    r = run(cfg)                                          # 잠금이 풀리면 정상 실행
    assert r['skipped'] is False and r['created'] == 1


# ───────── 일치 길이 제한 · 위험 정규식 · 제목 ─────────

@pytest.mark.parametrize('op', ['contains', 'regex'])
def test_match_truncated_to_max_chars(env, db, cfg, tgt, op):
    n = int(setting('detect.match_max_chars'))
    cond = [{'field': 'extra.blob', 'op': op, 'value': 'NEEDLE'}]
    rid = mk_rule(db, method='CONDITION', group_by='SOURCE_IP', conditions=cond)
    far, near = uniq_ip(), uniq_ip()
    ev(db, tgt, source_ip=far, extra={'blob': 'x' * (n + 10) + 'NEEDLE'})     # 상한 밖 -> 불일치
    ev(db, tgt, source_ip=near, extra={'blob': 'x' * (n - 10) + 'NEEDLE'})    # 상한 안 -> 일치
    assert run(cfg)['created'] == 1
    assert [t['group_key'] for t in threats_of(db, rid)] == [near]


def test_dangerous_regex_in_db_is_skipped_not_hung(env, db, cfg, tgt):
    bad = mk_rule(db, method='CONDITION', conditions=[{'field': 'extra.blob', 'op': 'regex', 'value': '(a+)+$'}])
    good = mk_rule(db, method='CONDITION', conditions=[{'field': 'extra.blob', 'op': 'contains', 'value': 'a'}])
    ip = uniq_ip()
    ev(db, tgt, source_ip=ip, extra={'blob': 'a' * 40 + 'b'})   # 실행되면 지수 시간
    t0 = time.monotonic()
    r = run(cfg)
    assert time.monotonic() - t0 < 5
    assert r['processed'] == 1 and threats_of(db, bad) == [] and len(threats_of(db, good)) == 1


def test_title_masks_account(env, db, cfg, tgt):
    secret = 'Pw-' + uid()
    host = 'h-' + uid()
    rid = mk_rule(db, method='CONDITION', group_by='USER_ACCOUNT',
                  conditions=[{'field': 'user_account', 'op': 'eq', 'value': secret}])
    ev(db, tgt, user_account=secret, host_name=host, source_ip=uniq_ip())
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    a = alert_of(db, t['threat_id'])
    assert secret not in a['title'] and f'계정 기준 (호스트 {host})' in a['title']
    assert t['group_key'] == f'{secret}@{host}'            # 원본 값은 위협 이벤트에 보존 (화면에서 권한별로 가림)


def test_title_masks_login_failure_observed(env, db, cfg, tgt):
    """로그인 실패 계열 + 계정 조건: 제목에 관측값(계정)이 들어가지 않는다."""
    secret = 'Pw-' + uid()
    rid = mk_rule(db, method='CONDITION', group_by='SOURCE_IP',
                  conditions=[{'field': 'user_account', 'op': 'eq', 'value': secret}])
    ev(db, tgt, user_account=secret, source_ip=uniq_ip())
    run(cfg)
    (t,) = threats_of(db, rid)
    assert secret not in alert_of(db, t['threat_id'])['title']


# ───────── 보안점검: 커서 건너뜀 · 창 읽기 상한 · 경보 폭주 · fail-open 정규식 · 설정 형식 ─────────

def links_of(db, threat_id):
    return db.execute('SELECT event_id FROM threat_event_link WHERE threat_id = %s ORDER BY event_id',
                      (threat_id,)).fetchall()


def test_cursor_stops_before_fresh_lower_id(env, db, cfg, tgt):
    """낮은 번호가 아직 lag 안이면 그 뒤의 높은 번호도 처리하지 않는다 (예전: 높은 번호 처리 → 낮은 번호 영영 누락)."""
    rid = mk_rule(db, method='CONDITION')
    before = cursor_id(db)
    low = ev(db, tgt, source_ip=uniq_ip(), age=0)
    ev(db, tgt, source_ip=uniq_ip(), age=60)
    r = run(cfg)
    assert r['processed'] == 0 and cursor_id(db) == before
    db.execute("UPDATE normalized_event SET created_at = now() - interval '1 minute' WHERE event_id = %s", (low,))
    r = run(cfg)
    assert r['processed'] == 2 and len(threats_of(db, rid)) == 2


def test_cursor_waits_for_uncommitted_lower_id(env, db, cfg, tgt):
    """낮은 번호를 쥔 트랜잭션이 아직 커밋 전이면 (lag 가 지났어도) 높은 번호를 처리하지 않는다."""
    rid = mk_rule(db, method='CONDITION')
    holder = connect(cfg)
    try:
        ev(holder, tgt, source_ip=uniq_ip(), age=60)        # 커밋 전 (다른 트랜잭션에서 안 보임)
        ev(db, tgt, source_ip=uniq_ip(), age=60)
        assert run(cfg)['processed'] == 0
        holder.commit()
    finally:
        holder.close()
    done = 0
    for _ in range(10):                                   # 다른 DB 의 짧은 트랜잭션이 잠깐 막을 수 있다
        done += run(cfg)['processed']
        if done == 2:
            break
        time.sleep(0.3)
    assert done == 2 and len(threats_of(db, rid)) == 2


def test_threshold_counts_in_sql_links_recent_only(env, db, cfg, tgt, monkeypatch):
    monkeypatch.setattr(threats, 'MAX_LINKS', 2)
    rid, ip = mk_rule(db, count=3), uniq_ip()
    base = datetime.now(UTC) - timedelta(seconds=30)
    ids = [ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i)) for i in range(5)]
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    assert t['event_count'] == 5 and t['first_event_time'] == base
    assert [x['event_id'] for x in links_of(db, t['threat_id'])] == ids[-2:]


def test_threshold_with_conditions_scan_capped(env, db, cfg, tgt, override):
    override('detect.window_scan_max', 3)
    rid, ip = mk_rule(db, count=1, conditions=[{'field': 'extra.k', 'op': 'eq', 'value': 'v'}]), uniq_ip()
    base = datetime.now(UTC) - timedelta(seconds=30)
    for i in range(5):
        ev(db, tgt, source_ip=ip, extra={'k': 'v'}, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    assert t['event_count'] == 3 and '3회 이상' in t['evidence']['observed']


def test_rule_run_cap(env, db, cfg, tgt, override, caplog):
    override('detect.max_threats_per_rule_run', 2)
    rid = mk_rule(db, method='CONDITION')
    ids = [ev(db, tgt, source_ip=uniq_ip()) for _ in range(4)]
    r = run(cfg)
    assert r['processed'] == 4 and r['created'] == 2 and cursor_id(db) == ids[-1]   # 처리 위치는 끝까지
    assert len(threats_of(db, rid)) == 2 and '상한' in caplog.text
    assert run(cfg)['processed'] == 0                     # 넘친 이벤트가 밀려 남지 않는다


@pytest.mark.parametrize('value', [None, 5, '', ['a']])
def test_regex_non_string_or_empty_skipped(env, db, cfg, tgt, value):
    bad = mk_rule(db, method='CONDITION', conditions=[{'field': 'extra.blob', 'op': 'regex', 'value': value}])
    ev(db, tgt, source_ip=uniq_ip(), extra={'blob': '5'})
    r = run(cfg)
    assert r['processed'] == 1 and threats_of(db, bad) == []


def test_regex_max_len_rechecked_at_run(env, db, cfg, tgt, override):
    override('detect.regex_max_len', 3)
    bad = mk_rule(db, method='CONDITION', conditions=[{'field': 'extra.blob', 'op': 'regex', 'value': 'abcd'}])
    ok = mk_rule(db, method='CONDITION', conditions=[{'field': 'extra.blob', 'op': 'regex', 'value': 'abc'}])
    ev(db, tgt, source_ip=uniq_ip(), extra={'blob': 'abcd'})
    run(cfg)
    assert threats_of(db, bad) == [] and len(threats_of(db, ok)) == 1


def test_non_integer_setting_falls_back(env, db, cfg, tgt, override, caplog):
    override('detect.match_max_chars', 'abc')
    rid = mk_rule(db, method='CONDITION')
    ev(db, tgt, source_ip=uniq_ip())
    assert run(cfg)['created'] == 1 and len(threats_of(db, rid)) == 1
    assert 'detect.match_max_chars' in caplog.text


# ───────── Q19 a: 정규식 실행 시간 제한 (regex timeout) ─────────

SLOW = {"pattern": r"(.*?,){20}z", "text": "," * 60}   # regex 모듈에서도 timeout(100ms) 을 넘는 패턴 (측정)


def regex_rule(db, field, pattern):
    return mk_rule(db, method="CONDITION", conditions=[{"field": field, "op": "regex", "value": pattern}])


def test_regex_timeout_no_match_others_fire(env, db, cfg, tgt, caplog):
    slow = regex_rule(db, "extra.blob", SLOW["pattern"])
    good = mk_rule(db, method="CONDITION", conditions=[{"field": "extra.blob", "op": "contains", "value": ","}])
    ev(db, tgt, source_ip=uniq_ip(), extra={"blob": SLOW["text"]})
    t0 = time.monotonic()
    r = run(cfg)
    assert time.monotonic() - t0 < 1.5
    assert r["processed"] == 1 and threats_of(db, slow) == [] and len(threats_of(db, good)) == 1
    assert caplog.text.count("정규식 실행 시간 초과") == 1


def test_regex_timeout_cap_skips_rule_for_run(env, db, cfg, tgt, override, caplog):
    override("detect.regex_timeout_max_per_run", 1)
    slow = regex_rule(db, "extra.blob", SLOW["pattern"])
    for _ in range(5):
        ev(db, tgt, source_ip=uniq_ip(), extra={"blob": SLOW["text"]})
    t0 = time.monotonic()
    assert run(cfg)["processed"] == 5
    assert time.monotonic() - t0 < 1.5 and threats_of(db, slow) == []
    assert caplog.text.count("(이번 실행") == 2 and "이번 실행 동안 건너뜀" in caplog.text   # 2번째에서 멈춤


@pytest.mark.parametrize("pattern,text", [(r".*.*.*.*.*=", "x" * 1000), (r"(a|a?)+$", "a" * 30 + "!")])
def test_backtracking_patterns_bounded(env, db, cfg, tgt, pattern, text):
    regex_rule(db, "extra.blob", pattern)
    good = mk_rule(db, method="CONDITION", conditions=[{"field": "extra.blob", "op": "contains", "value": text[:3]}])
    ev(db, tgt, source_ip=uniq_ip(), extra={"blob": text})
    t0 = time.monotonic()
    run(cfg)
    assert time.monotonic() - t0 < 1.5 and len(threats_of(db, good)) == 1


# ───────── 원문(message) 조건: 파싱 규칙이 없는 로그도 내용으로 탐지 ─────────

def test_message_condition_matches_raw_line(env, db, cfg, tgt):
    word = 'BACKDOOR-' + uid()
    rid = mk_rule(db, method='CONDITION', event_type=None, group_by='SOURCE_IP',
                  conditions=[{'field': 'message', 'op': 'contains', 'value': word}])
    hit, miss = uniq_ip(), uniq_ip()
    ev(db, tgt, event_type='syslog_generic', source_ip=hit, message=f'<13>Dec 14 10:00:00 h app: {word} opened')
    ev(db, tgt, event_type='syslog_generic', source_ip=miss, message='<13>Dec 14 10:00:00 h app: normal')
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    assert t['group_key'] == hit and word in t['evidence']['observed']
    assert threats.sensitive_field('message')               # VIEWER 에게는 근거 값이 가려진다


def test_message_regex_threshold(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=2, conditions=[{'field': 'message', 'op': 'regex', 'value': r'sqlmap/\d'}]), uniq_ip()
    for _ in range(3):
        ev(db, tgt, source_ip=ip, message='GET /?id=1 UA sqlmap/1.7')
    ev(db, tgt, source_ip=ip, message='GET / UA curl/8')     # 같은 IP 라도 원문이 다르면 세지 않는다
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    assert t['event_count'] == 3


# ───────── 중복 억제: 버리지 않고 기존 위협에 붙임 ─────────

def alerts_of_rule(db, rid):
    return db.execute('SELECT a.* FROM alert a JOIN threat_event t ON t.threat_id = a.threat_id WHERE t.rule_id = %s',
                      (rid,)).fetchall()


def test_suppressed_threshold_events_attach(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=1, suppress=120), uniq_ip()
    base = datetime.now(UTC) - timedelta(seconds=40)
    for i in (0, 1):
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    status = alert_of(db, t['threat_id'])['status']
    for i in (10, 11):                                    # 다음 회차, 억제 시간 안 -> 새 위협 · 경보 없이 붙임
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 0
    (t2,) = threats_of(db, rid)
    assert t2['threat_id'] == t['threat_id'] and t2['event_count'] == 4
    assert t2['first_event_time'] == base and t2['last_event_time'] == base + timedelta(seconds=11)
    assert t2['flow_summary'] is None                     # 건수가 바뀌어 상세를 열 때 다시 만든다
    assert threats.events.count_links(db, t['threat_id']) == 4
    (a,) = alerts_of_rule(db, rid)
    assert a['status'] == status and a['updated_at'] >= a['created_at']
    from services import alerts                           # 경보 목록에 '반복 N회' 로 보이는 값
    shown = alerts.get(db, a['alert_id'])
    assert shown['event_count'] == 4 and shown['last_event_time'] is not None
    run(cfg)                                              # 새 이벤트 없음 -> 그대로
    assert threats_of(db, rid)[0]['event_count'] == 4


def test_suppressed_condition_events_attach_in_batch_and_later(env, db, cfg, tgt):
    rid = mk_rule(db, method='CONDITION', suppress=120,
                  conditions=[{'field': 'extra.tag', 'op': 'contains', 'value': 'ATT'}])
    ip, base = uniq_ip(), datetime.now(UTC) - timedelta(seconds=40)
    for i in (0, 1, 2):                                   # 같은 실행: 첫 건이 위협, 나머지는 거기에 붙음
        ev(db, tgt, source_ip=ip, extra={'tag': 'ATT'}, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    assert t['event_count'] == 3 and t['last_event_time'] == base + timedelta(seconds=2)
    ev(db, tgt, source_ip=ip, extra={'tag': 'ATT'}, event_time=base + timedelta(seconds=5))
    assert run(cfg)['created'] == 0
    (t2,) = threats_of(db, rid)
    assert t2['event_count'] == 4 and t2['last_event_time'] == base + timedelta(seconds=5)
    assert threats.events.count_links(db, t['threat_id']) == 4 and len(alerts_of_rule(db, rid)) == 1


def test_after_suppress_window_new_threat_and_alert(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=1, suppress=30), uniq_ip()
    base = datetime.now(UTC) - timedelta(seconds=200)
    for i in (0, 1):
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    for i in (100, 101):                                  # 억제 시간(30초) 지난 뒤
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    first, second = threats_of(db, rid)
    assert first['event_count'] == 2 and second['last_event_time'] == base + timedelta(seconds=101)
    assert len(alerts_of_rule(db, rid)) == 2


def test_resolved_alert_within_window_makes_new_threat(env, db, cfg, tgt):
    rid, ip = mk_rule(db, count=1, suppress=120), uniq_ip()
    base = datetime.now(UTC) - timedelta(seconds=40)
    for i in (0, 1):
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    (t,) = threats_of(db, rid)
    db.execute("UPDATE alert SET status = 'RESOLVED', resolved_at = now() WHERE threat_id = %s", (t['threat_id'],))
    for i in (10, 11):                                    # 억제 시간 안이지만 앞 경보가 처리 완료 -> 새 위협 · 경보
        ev(db, tgt, source_ip=ip, event_time=base + timedelta(seconds=i))
    assert run(cfg)['created'] == 1
    first, second = threats_of(db, rid)
    assert first['event_count'] == 2 and alert_of(db, first['threat_id'])['status'] == 'RESOLVED'
    assert alert_of(db, second['threat_id'])['status'] == 'NEW' and len(alerts_of_rule(db, rid)) == 2

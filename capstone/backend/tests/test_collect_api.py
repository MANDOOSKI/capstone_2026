"""수집 관리 API: 업로드(No 41-42) · 상태/통계/오류/이력(No 45-54) · IP 제약(Q4) · 07 SQL."""
import hashlib
import io
import os
import stat
import uuid
from datetime import datetime, timedelta

import psycopg
import pytest

from collector.sources import process_one_upload
from collector.store import Stats
from config import Config
from conftest import do_login, mk_target, setting, uniq_ip
from services.common import KST

ORIGIN = {'Origin': 'http://localhost'}


# ───────── 업로드 ─────────

def drain(cfg):
    st = Stats()
    while process_one_upload(cfg, st):
        pass
    return st


@pytest.fixture
def uploads(app, cfg, tmp_path, monkeypatch):
    d = str(tmp_path / 'uploads')
    monkeypatch.setitem(app.config, 'UPLOAD_DIR', d)
    monkeypatch.setattr(Config, 'UPLOAD_DIR', d)
    yield d
    drain(cfg)


def up(client, tid, content, name='a.log', headers=ORIGIN, **kw):
    return client.post(f'/api/collect-targets/{tid}/uploads', data={'file': (io.BytesIO(content), name)},
                       content_type='multipart/form-data', headers=headers, **kw)


def uniq(prefix=b''):
    return prefix + uuid.uuid4().hex.encode()


def file_target(db, **kw):
    return mk_target(db, method='FILE_UPLOAD', **kw)


def job_of(db, job_id):
    return db.execute('SELECT * FROM collect_job WHERE job_id=%s', (job_id,)).fetchone()


def test_upload_202_stored_and_processed(logged, db, cfg, uploads):  # No 41-42
    client, u = logged
    t = file_target(db)
    lines = [uniq(b'line-') for _ in range(3)]
    content = lines[0] + b'\n\n' + lines[1] + b'\n   \n' + lines[2]     # 빈 줄 · 공백 줄
    r = up(client, t['target_id'], content)
    assert r.status_code == 202, r.json
    assert r.json['status'] == 'RUNNING' and r.json['retry'] is False
    digest = hashlib.sha256(content).hexdigest()
    path = os.path.join(uploads, digest)
    assert os.path.isfile(path) and open(path, 'rb').read() == content
    assert stat.S_IMODE(os.stat(uploads).st_mode) == 0o700
    f = db.execute('SELECT * FROM upload_file WHERE file_id=%s', (r.json['file_id'],)).fetchone()
    assert f['sha256'] == digest and f['uploaded_by'] == u['user_id'] and f['encoding'] is None
    assert f['original_name'] == 'a.log' and f['target_id'] == t['target_id']
    j = job_of(db, r.json['job_id'])
    assert j['status'] == 'RUNNING' and j['trigger_type'] == 'MANUAL' and j['collect_method'] == 'FILE_UPLOAD'
    drain(cfg)
    j = job_of(db, r.json['job_id'])
    assert j['status'] == 'SUCCESS' and j['collected_count'] == 3 and j['finished_at']
    assert db.execute('SELECT encoding FROM upload_file WHERE file_id=%s', (f['file_id'],)).fetchone()['encoding'] == 'UTF-8'
    msgs = [x['raw_message'] for x in db.execute('SELECT raw_message FROM raw_log WHERE job_id=%s ORDER BY raw_log_id',
                                                  (j['job_id'],))]
    assert msgs == [x.decode() for x in lines]


def test_upload_cp949_processed(logged, db, cfg, uploads):  # No 42
    client, _ = logged
    t = file_target(db)
    tag = uuid.uuid4().hex
    content = f'한글 로그 {tag}\n두번째 줄 {tag}'.encode('cp949')
    r = up(client, t['target_id'], content)
    assert r.status_code == 202
    drain(cfg)
    j = job_of(db, r.json['job_id'])
    assert j['status'] == 'SUCCESS' and j['collected_count'] == 2
    assert db.execute('SELECT encoding FROM upload_file WHERE file_id=%s', (r.json['file_id'],)).fetchone()['encoding'] == 'CP949'
    assert db.execute('SELECT raw_message FROM raw_log WHERE job_id=%s ORDER BY raw_log_id LIMIT 1',
                      (j['job_id'],)).fetchone()['raw_message'] == f'한글 로그 {tag}'


def test_upload_encoding_failure_then_retry(logged, db, cfg, uploads):  # No 42
    client, _ = logged
    t, other = file_target(db), file_target(db)
    content = b'\xff\xff\xff ' + uniq()
    r = up(client, t['target_id'], content)
    assert r.status_code == 202
    drain(cfg)
    j = job_of(db, r.json['job_id'])
    assert j['status'] == 'FAIL' and j['error_cause'] == '인코딩 감지 실패'
    assert db.execute('SELECT encoding FROM upload_file WHERE file_id=%s', (r.json['file_id'],)).fetchone()['encoding'] is None
    # 같은 대상에 다시 올리면 재처리 (같은 file_id)
    r2 = up(client, t['target_id'], content)
    assert r2.status_code == 202 and r2.json['retry'] is True and r2.json['file_id'] == r.json['file_id']
    assert r2.json['job_id'] != r.json['job_id']
    # 다른 대상이면 409
    assert up(client, other['target_id'], content).status_code == 409


def test_upload_same_file_409(logged, db, cfg, uploads):  # No 41
    client, _ = logged
    t = file_target(db)
    content = uniq(b'dup-')
    assert up(client, t['target_id'], content).status_code == 202
    assert up(client, t['target_id'], content).status_code == 409           # 처리 전(RUNNING)
    drain(cfg)
    assert up(client, t['target_id'], content).status_code == 409           # 성공 후
    assert up(client, file_target(db)['target_id'], content).status_code == 409   # 다른 대상


@pytest.mark.parametrize('name,content', [
    ('x.zip', b'whatever'), ('x.gz', b'whatever'), ('x.tar', b'whatever'), ('X.7Z', b'whatever'),
    ('plain.log', b'PK\x03\x04' + b'0' * 10), ('plain.log', b'\x1f\x8b\x08' + b'0' * 10),
    ('plain.log', b'BZh9' + b'1' * 10), ('plain.log', b'7z\xbc\xaf\x27\x1c' + b'0'),
])
def test_upload_archive_rejected(logged, db, uploads, name, content):  # No 41
    client, _ = logged
    r = up(client, file_target(db)['target_id'], content + uniq(), name)
    assert r.status_code == 400


def test_upload_empty_400(logged, db, uploads):
    client, _ = logged
    assert up(client, file_target(db)['target_id'], b'').status_code == 400


def test_upload_missing_file_field_400(logged, db, uploads):
    client, _ = logged
    t = file_target(db)
    r = client.post(f"/api/collect-targets/{t['target_id']}/uploads", data={'x': 'y'},
                    content_type='multipart/form-data', headers=ORIGIN)
    assert r.status_code == 400


def test_upload_inactive_and_missing_target(logged, db, uploads):
    client, _ = logged
    assert up(client, file_target(db, active=False)['target_id'], uniq()).status_code == 400
    assert up(client, 999999999, uniq()).status_code == 404
    t = file_target(db)
    db.execute('UPDATE collect_target SET deleted_at = now() WHERE target_id=%s', (t['target_id'],))
    assert up(client, t['target_id'], uniq()).status_code == 404


def test_upload_too_large_413(logged, db, uploads, app, monkeypatch):
    client, _ = logged
    monkeypatch.setitem(app.config, 'UPLOAD_MAX_BYTES', 1024)
    r = up(client, file_target(db)['target_id'], b'x' * 4096)
    assert r.status_code == 413
    assert not [n for n in os.listdir(uploads) if not n.startswith('.')] if os.path.isdir(uploads) else True


def test_upload_viewer_403_and_requires_login(app, mk_user, db, uploads):
    t = file_target(db)
    c = app.test_client()
    do_login(c, mk_user('VIEWER'))
    assert up(c, t['target_id'], uniq()).status_code == 403
    assert up(app.test_client(), t['target_id'], uniq()).status_code == 401


def test_upload_requires_origin(logged, db, uploads):
    client, _ = logged
    t = file_target(db)
    assert up(client, t['target_id'], uniq(), headers={}).status_code == 403
    assert up(client, t['target_id'], uniq(), headers={'Origin': 'http://evil.example'}).status_code == 403


def test_multipart_rejected_elsewhere_415(logged, db):
    client, _ = logged
    r = client.post('/api/collect-targets', data={'name': 'x'}, content_type='multipart/form-data', headers=ORIGIN)
    assert r.status_code == 415
    t = file_target(db)
    r = client.post(f"/api/collect-targets/{t['target_id']}/uploadsX", data={'file': (io.BytesIO(b'a'), 'a.log')},
                    content_type='multipart/form-data', headers=ORIGIN)
    assert r.status_code in (415, 404)
    r = client.put(f"/api/collect-targets/{t['target_id']}", data={'file': (io.BytesIO(b'a'), 'a.log')},
                   content_type='multipart/form-data', headers=ORIGIN)
    assert r.status_code == 415


def test_json_body_limit_still_applies(logged):
    client, _ = logged
    r = client.post('/api/collect-targets', json={'name': 'x', 'description': 'd' * (Config.MAX_CONTENT_LENGTH + 10)})
    assert r.status_code == 413


def test_upload_filename_path_sanitized(logged, db, uploads):
    client, _ = logged
    t = file_target(db)
    for bad, expect in (('../../etc/passwd', 'passwd'), ('/abs/path/x.log', 'x.log')):
        r = up(client, t['target_id'], uniq(), bad)
        assert r.status_code == 202, bad
        f = db.execute('SELECT original_name, stored_path FROM upload_file WHERE file_id=%s', (r.json['file_id'],)).fetchone()
        assert f['original_name'] == expect
        assert os.path.dirname(f['stored_path']) == uploads
    # 백슬래시 경로는 werkzeug 가 멀티파트 파싱 단계에서 이미 벗겨 보냄 -> 어떤 경우든 구분자가 남지 않아야 함
    r = up(client, t['target_id'], uniq(), '..\\..\\win\\sys.log')
    assert r.status_code == 202
    name = db.execute('SELECT original_name FROM upload_file WHERE file_id=%s', (r.json['file_id'],)).fetchone()['original_name']
    assert '/' not in name and '\\' not in name


# ───────── 수집 상태 (No 45-49) ─────────

def set_status(db, message, age_sec=0, status='UP'):
    db.execute(
        """
        INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
        VALUES ('COLLECTOR', '수집기', %s, 't', %s, now() - make_interval(secs => %s))
        ON CONFLICT (service_code) DO UPDATE SET status = EXCLUDED.status, message = EXCLUDED.message,
               last_heartbeat_at = EXCLUDED.last_heartbeat_at
        """, (status, message, age_sec))


def test_status_alive_and_stale(logged, db):  # No 45
    client, _ = logged
    stale = int(setting('collect.heartbeat_stale_sec'))
    set_status(db, '{"syslog": {"port": 1}}', 0)
    r = client.get('/api/collect/status').json
    assert r['stale_sec'] == stale and r['collector']['alive'] is True
    assert r['collector']['message'] == {'syslog': {'port': 1}} and r['collector']['status'] == 'UP'
    set_status(db, '{}', stale + 10)
    assert client.get('/api/collect/status').json['collector']['alive'] is False


@pytest.mark.parametrize('msg', ['not json{', '[1, 2]', '', '"str"', '{"a":'])
def test_status_broken_message_no_500(logged, db, msg):  # No 45
    client, _ = logged
    set_status(db, msg)
    r = client.get('/api/collect/status')
    assert r.status_code == 200 and r.json['collector']['message'] == {}


def test_status_no_row(logged, db):
    client, _ = logged
    db.execute("DELETE FROM service_status WHERE service_code='COLLECTOR'")
    r = client.get('/api/collect/status')
    assert r.status_code == 200 and r.json['collector']['alive'] is False and r.json['collector']['status'] is None


def add_job(db, tid, status='SUCCESS', collected=0, dup=0, started='now()', cause=None):
    return db.execute(
        f"INSERT INTO collect_job (target_id, collect_method, trigger_type, started_at, finished_at, status, "
        f"collected_count, duplicate_count, error_cause) VALUES (%s,'SYSLOG','AUTO',{started}, now(), %s, %s, %s, %s) "
        f"RETURNING job_id", (tid, status, collected, dup, cause)).fetchone()['job_id']


def kst_date(delta_days=0):
    return (datetime.now(KST) + timedelta(days=delta_days)).date().isoformat()


def test_stats_aggregates_by_period(logged, db):  # No 46-47
    client, _ = logged
    t = mk_target(db)
    add_job(db, t['target_id'], collected=10, dup=2)
    add_job(db, t['target_id'], collected=5, dup=1)
    add_job(db, t['target_id'], collected=100, dup=0, started="now() - interval '5 days'")
    rows = {r['target_id']: r for r in client.get('/api/collect/stats').json}      # 기본: 오늘
    r = rows[t['target_id']]
    assert (r['job_count'], r['collected_count'], r['duplicate_count']) == (2, 15, 3)
    old = kst_date(-5)
    rows = {r['target_id']: r for r in client.get('/api/collect/stats', query_string={'from': old, 'to': old}).json}
    assert rows[t['target_id']]['collected_count'] == 100 and rows[t['target_id']]['job_count'] == 1
    assert client.get('/api/collect/stats', query_string={'from': 'xx'}).status_code == 400


def test_errors_only_fail_and_partial(logged, db):  # No 48-49
    client, _ = logged
    t = mk_target(db)
    for s in ('SUCCESS', 'RUNNING', 'FAIL', 'PARTIAL'):
        add_job(db, t['target_id'], status=s, cause='c')
    r = client.get('/api/collect/errors', query_string={'target_id': t['target_id']}).json
    assert r['total'] == 2 and sorted(x['status'] for x in r['content']) == ['FAIL', 'PARTIAL']


def test_jobs_filters_paging_and_bad_dates(logged, db):  # No 50-54
    client, _ = logged
    a, b = mk_target(db), mk_target(db)
    for i in range(5):
        add_job(db, a['target_id'], collected=i)
    add_job(db, a['target_id'], collected=99, started="now() - interval '10 days'")
    add_job(db, b['target_id'])
    g = lambda **q: client.get('/api/collect/jobs', query_string=q)  # noqa: E731
    r = g(target_id=a['target_id']).json
    assert r['total'] == 6 and all(x['target_id'] == a['target_id'] for x in r['content'])
    assert r['content'][0]['target_name'] == a['name']
    starts = [x['started_at'] for x in r['content']]
    assert starts == sorted(starts, reverse=True)
    p0 = g(target_id=a['target_id'], size=4, page=0).json
    p1 = g(target_id=a['target_id'], size=4, page=1).json
    assert len(p0['content']) == 4 and len(p1['content']) == 2 and p0['total'] == p1['total'] == 6
    assert {x['job_id'] for x in p0['content']}.isdisjoint({x['job_id'] for x in p1['content']})
    old = kst_date(-10)
    r = g(target_id=a['target_id'], **{'from': old, 'to': old}).json
    assert r['total'] == 1 and r['content'][0]['collected_count'] == 99
    r = g(target_id=a['target_id'], **{'from': kst_date(-1), 'to': kst_date(0)}).json
    assert r['total'] == 5
    assert g(**{'from': '2026-13-45'}).status_code == 400
    assert g(**{'to': 'abc'}).status_code == 400
    assert g(**{'from': kst_date(0), 'to': kst_date(-3)}).status_code == 400
    assert g(page='x').status_code == 400
    assert len(g(size=100000, target_id=a['target_id']).json['content']) == 6   # size 상한 안에서 동작


def test_collect_apis_require_login(client):
    for p in ('/api/collect/status', '/api/collect/stats', '/api/collect/errors', '/api/collect/jobs'):
        assert client.get(p).status_code == 401, p


# ───────── IP 제약 (Q4) ─────────

def _syslog(client, ip, **kw):
    body = {'name': 't-' + uuid.uuid4().hex[:8], 'ip_address': ip, 'log_type_code': 'AUTH',
            'collect_method': 'SYSLOG', 'syslog_protocol': 'UDP'} | kw
    return client.post('/api/collect-targets', json=body)


def test_syslog_ip_unique_among_active(logged, db):  # Q4
    client, _ = logged
    ip = uniq_ip()
    r1 = _syslog(client, ip)
    assert r1.status_code == 201
    assert _syslog(client, ip).status_code == 409
    # 자기 자신 수정은 통과
    body = {k: r1.json[k] for k in ('name', 'ip_address', 'log_type_code', 'collect_method', 'syslog_protocol',
                                     'syslog_port', 'is_active')} | {'description': 'edited'}
    assert client.put(f"/api/collect-targets/{r1.json['target_id']}", json=body).status_code == 200
    # 비활성 대상으로는 등록 가능, 그러나 활성화하려면 충돌
    r2 = _syslog(client, ip, is_active=False)
    assert r2.status_code == 201
    body2 = {k: r2.json[k] for k in ('name', 'ip_address', 'log_type_code', 'collect_method', 'syslog_protocol',
                                      'syslog_port')} | {'is_active': True}
    assert client.put(f"/api/collect-targets/{r2.json['target_id']}", json=body2).status_code == 409


def test_syslog_ip_ignores_inactive_and_deleted(logged, db):  # Q4
    client, _ = logged
    ip1, ip2 = uniq_ip(), uniq_ip()
    a = _syslog(client, ip1, is_active=False)
    assert a.status_code == 201 and _syslog(client, ip1).status_code == 201     # 비활성과는 충돌 없음
    b = _syslog(client, ip2)
    assert b.status_code == 201
    assert client.delete(f"/api/collect-targets/{b.json['target_id']}").status_code == 204
    assert _syslog(client, ip2).status_code == 201                             # 삭제된 대상과는 충돌 없음


def test_syslog_ip_unique_vs_other_methods(logged, db):  # Q4
    client, _ = logged
    ip = uniq_ip()
    assert _syslog(client, ip).status_code == 201
    r = client.post('/api/collect-targets', json={'name': 't-' + uuid.uuid4().hex[:8], 'ip_address': ip,
                                                  'log_type_code': 'AUTH', 'collect_method': 'FILE_UPLOAD'})
    assert r.status_code == 201


def test_db_unique_index_enforced(db):  # Q4 (DB 수준)
    t = mk_target(db)
    with pytest.raises(psycopg.errors.UniqueViolation):
        mk_target(db, ip=t['ip'])


# ───────── 07 SQL ─────────

def test_ddl_indexes_and_message_text(db):
    idx = {r['indexname'] for r in db.execute(
        "SELECT indexname FROM pg_indexes WHERE indexname IN ('uq_collect_target_syslog_ip','uq_upload_file_sha256')")}
    assert idx == {'uq_collect_target_syslog_ip', 'uq_upload_file_sha256'}
    dt = db.execute("SELECT data_type FROM information_schema.columns WHERE table_name='service_status' "
                    "AND column_name='message'").fetchone()['data_type']
    assert dt == 'text'
    assert db.execute("SELECT to_regclass('raw_log_default') AS r").fetchone()['r'] is not None


def test_ensure_partitions_moves_default_rows(db):
    cur = db.execute("SELECT date_trunc('month', now() AT TIME ZONE 'UTC')::date AS m").fetchone()['m']
    month = None
    for n in range(1, 60):
        m = (cur.replace(day=1) + timedelta(days=32 * n)).replace(day=1)
        # n 개월 뒤의 1일이 아닐 수 있어 달 단위 보정
        y, mo = cur.year + (cur.month - 1 + n) // 12, (cur.month - 1 + n) % 12 + 1
        m = cur.replace(year=y, month=mo, day=1)
        part = f'raw_log_{m:%Y_%m}'
        if db.execute('SELECT to_regclass(%s) AS r', (part,)).fetchone()['r'] is None:
            month, months_ahead = m, n
            break
    assert month, '파티션이 없는 달을 찾지 못함'
    t = mk_target(db)
    at = f'{month:%Y-%m}-15 12:00:00+00'
    db.execute("INSERT INTO raw_log (received_at, target_id, log_type_code, raw_message, dedup_hash) "
               "VALUES (%s, %s, 'AUTH', 'part-test', %s)", (at, t['target_id'], 'e' * 64))
    try:
        in_default = db.execute("SELECT count(*) AS n FROM raw_log_default WHERE target_id=%s",
                                (t['target_id'],)).fetchone()['n']
        assert in_default == 1
        try:
            db.execute('SELECT ensure_partitions(%s)', (months_ahead,))
        except (psycopg.errors.InsufficientPrivilege, psycopg.errors.OperationalError) as e:
            pytest.skip(f'siren_app 은 소유자가 아니라 ensure_partitions 실행 불가: {e}')
        assert db.execute('SELECT to_regclass(%s) AS r', (f'raw_log_{month:%Y_%m}',)).fetchone()['r'] is not None
        assert db.execute("SELECT count(*) AS n FROM raw_log_default WHERE target_id=%s",
                          (t['target_id'],)).fetchone()['n'] == 0
        assert db.execute("SELECT count(*) AS n FROM raw_log WHERE target_id=%s", (t['target_id'],)).fetchone()['n'] == 1
    finally:
        db.execute('DELETE FROM raw_log WHERE target_id=%s', (t['target_id'],))

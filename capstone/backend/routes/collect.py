"""2. 로그 수집 관리 · 파일 업로드 · 수집 상태 · 수집 이력 (기능정의서 No 41–54).

업로드 흐름 (코더 A 수집기와의 공유 계약)
  웹이 UPLOAD_DIR/<sha256> 에 저장 → upload_file(encoding NULL) INSERT
  → collect_job(MANUAL · FILE_UPLOAD · RUNNING) INSERT → 수집기가 가져가 처리하고 결과를 채운다.
"""
import glob
import hashlib
import json
import os
import shutil
import tempfile
from datetime import date, datetime, time, timedelta

from croniter import croniter
from flask import Blueprint, jsonify, request
from psycopg import errors

from database.db import get_db
from routes.collect_target import INTERNAL_TARGET, cron_error, self_target_name
from services import settings
from services.common import (KST, ApiError, audit, config_value, current_user_id, iso,
                             register_error_handlers, require_writable)

bp = Blueprint('collect', __name__, url_prefix='/api')
register_error_handlers(bp)

MENU = '로그 수집 관리'
DUPLICATE_FILE = '이미 업로드한 파일입니다'

# 압축 파일 거절 (확장자 + 매직 바이트). 수집기는 평문 로그만 읽는다
ARCHIVE_EXT = ('.gz', '.tgz', '.zip', '.bz2', '.tbz2', '.xz', '.txz', '.7z', '.rar', '.tar', '.zst', '.lz4', '.z')
ARCHIVE_MAGIC = (b'\x1f\x8b', b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08', b'BZh', b'\xfd7zXZ\x00',
                 b"7z\xbc\xaf'\x1c", b'Rar!\x1a\x07', b'\x28\xb5\x2f\xfd', b'\x04\x22\x4d\x18', b'\x1f\x9d')


def is_archive(name, head):
    return (name.lower().endswith(ARCHIVE_EXT) or head.startswith(ARCHIVE_MAGIC)
            or head[257:262] == b'ustar')


# ───────────── 공통 조회 조건 ─────────────

def int_arg(name, default):
    v = request.args.get(name)
    if v in (None, ''):
        return default
    try:
        return int(v)
    except ValueError:
        raise ApiError.bad_request(f'{name} 값은 숫자여야 합니다.') from None


MAX_OFFSET = 10 ** 6   # page * size 상한. 큰 OFFSET 으로 DB 를 오래 훑게 하는 요청 차단 (보안점검 L4)


def page_args():
    """(page, size). size 1~200, page * size 가 MAX_OFFSET 를 넘으면 400."""
    page, size = max(int_arg('page', 0), 0), min(max(int_arg('size', 50), 1), 200)
    if page * size > MAX_OFFSET:
        raise ApiError.bad_request('페이지 범위를 벗어났습니다. 조건을 좁혀 주세요.')
    return page, size


def date_arg(name, label, default=None):
    v = request.args.get(name)
    if not v:
        return default
    try:
        return date.fromisoformat(v)
    except ValueError:
        raise ApiError.bad_request(f'{label} 형식은 YYYY-MM-DD 입니다.') from None


def period(default_today):
    """from/to (KST 날짜, 종료일 당일 포함) → (시작 시각, 끝 시각). 생략 시 오늘 또는 제한 없음."""
    today = datetime.now(KST).date() if default_today else None
    start, end = date_arg('from', '시작일', today), date_arg('to', '종료일', today)
    if start and end and start > end:
        raise ApiError.bad_request('시작일이 종료일보다 늦습니다.')
    return (start and datetime.combine(start, time.min, KST),
            end and datetime.combine(end + timedelta(days=1), time.min, KST))


# ───────────── 파일 업로드 (No 41–42) ─────────────

@bp.post('/collect-targets/<int:target_id>/uploads')
def upload(target_id):
    # 보안: 전역 본문 상한(MAX_REQUEST_BYTES, 64KB)을 이 요청만 UPLOAD_MAX_BYTES 로 올린다 (Flask 3.1 요청별 설정).
    # request.files 접근(본문 읽기)보다 먼저 설정해야 적용된다. 가드(routes/auth.py)는 본문을 읽지 않는다.
    request.max_content_length = config_value('UPLOAD_MAX_BYTES')
    conn = get_db()
    require_writable(conn)
    target = conn.execute(
        'SELECT target_id, name, log_type_code, is_active FROM collect_target'
        ' WHERE target_id = %s AND deleted_at IS NULL', (target_id,)).fetchone()
    if target is None:
        raise ApiError.not_found('수집 대상')
    if target['name'] == self_target_name(conn):
        raise ApiError.bad_request(INTERNAL_TARGET)
    if not target['is_active']:
        raise ApiError.bad_request('비활성 수집 대상에는 업로드할 수 없습니다.')

    f = request.files.get('file')
    if f is None or not f.filename:
        raise ApiError.bad_request('업로드할 파일을 선택하세요.')
    # 원래 이름은 표시용으로만 저장 (경로 조작 방지: 디렉터리 부분 제거). 저장 이름은 SHA-256
    name = ''.join(c for c in os.path.basename(f.filename.replace('\\', '/')) if c.isprintable())[:255] or 'upload'
    if is_archive(name, b''):
        raise ApiError.bad_request('압축을 풀어서 올려 주세요')

    upload_dir = config_value('UPLOAD_DIR')
    os.makedirs(upload_dir, mode=0o700, exist_ok=True)
    os.chmod(upload_dir, 0o700)
    # 디스크 보호: 저장 후에도 UPLOAD_MIN_FREE_BYTES 이상 남아야 한다. 크기는 본문 길이(파일 크기 이상)로 어림
    incoming = request.content_length or config_value('UPLOAD_MAX_BYTES')
    if shutil.disk_usage(upload_dir).free - incoming < config_value('UPLOAD_MIN_FREE_BYTES'):
        raise ApiError(507, '저장 공간이 부족합니다')
    fd, tmp = tempfile.mkstemp(dir=upload_dir, prefix='.part-')   # 0600
    sha, size, head = hashlib.sha256(), 0, b''
    try:
        with os.fdopen(fd, 'wb') as out:
            while chunk := f.stream.read(1 << 20):
                if len(head) < 512:
                    head += chunk[:512 - len(head)]
                sha.update(chunk)
                out.write(chunk)
                size += len(chunk)
        if size == 0:
            raise ApiError.bad_request('빈 파일입니다.')
        if is_archive(name, head):
            raise ApiError.bad_request('압축을 풀어서 올려 주세요')
        digest = sha.hexdigest()
        path = os.path.join(upload_dir, digest)
        prev = conn.execute(
            """
            SELECT f.file_id, f.target_id, f.stored_path,
                   (SELECT j.status FROM collect_job j WHERE j.file_id = f.file_id
                     ORDER BY j.started_at DESC, j.job_id DESC LIMIT 1) AS last_status
              FROM upload_file f WHERE f.sha256 = %s
            """, (digest,)).fetchone()
        # 같은 파일: 마지막 작업이 FAIL 이고 같은 대상이면 기존 파일로 재처리, 그 밖에는 거절
        if prev and (prev['last_status'] != 'FAIL' or prev['target_id'] != target_id):
            raise ApiError(409, DUPLICATE_FILE)
        if prev:
            path = prev['stored_path']
        created = not os.path.exists(path)   # 이미 있던 파일(다른 업로드의 원본)은 실패해도 지우지 않는다
        if created:
            os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

    try:
        file_id = prev and prev['file_id']
        if not prev:
            file_id = conn.execute(
                """
                INSERT INTO upload_file (target_id, log_type_code, original_name, stored_path, file_size,
                                         sha256, encoding, uploaded_by)
                VALUES (%s, %s, %s, %s, %s, %s, NULL, %s) RETURNING file_id
                """, (target_id, target['log_type_code'], name, path, size, digest,
                      current_user_id(conn))).fetchone()['file_id']
        job_id = conn.execute(
            """
            INSERT INTO collect_job (target_id, collect_method, trigger_type, file_id, started_at, status)
            VALUES (%s, 'FILE_UPLOAD', 'MANUAL', %s, now(), 'RUNNING') RETURNING job_id
            """, (target_id, file_id)).fetchone()['job_id']
        detail = {'target_id': target_id, 'original_name': name, 'file_size': size, 'sha256': digest,
                  'job_id': job_id, 'retry': bool(prev)}
        if prev:
            audit(conn, MENU, 'CREATE', 'collect_job', job_id, None, detail,
                  f"'{target['name']}' 로그 파일 '{name}' 재처리 요청 (이전 작업 실패)")
        else:
            audit(conn, MENU, 'CREATE', 'upload_file', file_id, None, detail,
                  f"'{target['name']}' 로그 파일 '{name}' 업로드")
        conn.commit()   # teardown 커밋이 실패하면 파일을 지울 수 없으므로 여기서 확정
    except BaseException as e:
        conn.rollback()
        _discard(conn, path, created)
        # 동시에 같은 파일을 올려 다른 요청이 먼저 커밋한 경우 (07 의 uq_upload_file_sha256)
        if isinstance(e, errors.UniqueViolation) and e.diag.constraint_name == 'uq_upload_file_sha256':
            raise ApiError(409, DUPLICATE_FILE) from None
        raise
    return jsonify(job_id=job_id, file_id=file_id, status='RUNNING', retry=bool(prev)), 202


@bp.record_once
def _clean_stale_parts(state):
    """앱 생성 시 중단된 업로드의 임시 파일(.part-*) 중 1시간 넘은 것을 지운다 (진행 중인 업로드는 남김)."""
    cutoff = datetime.now().timestamp() - 3600
    for p in glob.glob(os.path.join(state.app.config['UPLOAD_DIR'], '.part-*')):
        try:
            if os.path.getmtime(p) < cutoff:
                os.remove(p)
        except OSError:
            pass


def _discard(conn, path, created):
    """DB 기록 실패 시 이번 요청이 만든 파일만 지운다. 동시 업로드의 승자가 같은 경로를 참조하면 남긴다."""
    if created and not conn.execute('SELECT 1 FROM upload_file WHERE stored_path = %s', (path,)).fetchone():
        os.remove(path)


# ───────────── 수집 상태 (No 45–49) ─────────────

def _message(s):
    """service_status.message(JSON 문자열 또는 JSONB) → dict. 서비스가 없거나 형식이 깨졌으면 빈 dict."""
    if isinstance(s, dict):
        return s
    try:
        m = json.loads(s or '')
    except (TypeError, ValueError):
        return {}
    return m if isinstance(m, dict) else {}


def service_state(conn, code, stale_sec):
    """service_status 한 행 → {status, last_heartbeat_at, message, alive}. 행이 없으면 alive=False.

    alive: 마지막 heartbeat 가 stale_sec 이내 (DB 시계 기준). 수집기(COLLECTOR) · 파서(PARSER) 공용.
    """
    row = conn.execute(
        """
        SELECT status, last_heartbeat_at, message,
               now() - last_heartbeat_at <= make_interval(secs => %s) AS alive
          FROM service_status WHERE service_code = %s
        """, (stale_sec, code)).fetchone()
    if row is None:
        return {'status': None, 'last_heartbeat_at': None, 'message': {}, 'alive': False}
    return {'status': row['status'], 'last_heartbeat_at': iso(row['last_heartbeat_at']),
            'message': _message(row['message']), 'alive': bool(row['alive'])}


@bp.get('/collect/status')
def collect_status():
    conn = get_db()
    stale = int(settings.get(conn, 'collect.heartbeat_stale_sec'))
    collector = service_state(conn, 'COLLECTOR', stale)
    # rest_token_prefix: 등록 폼의 인증 참조 이름 형식 안내용
    return jsonify(collector=collector, stale_sec=stale, rest_token_prefix=config_value('REST_TOKEN_PREFIX'))


@bp.get('/collect/stats')
def collect_stats():
    start, end = period(default_today=True)
    rows = get_db().execute(
        """
        SELECT t.target_id, t.name, t.collect_method, t.last_collected_at,
               count(j.job_id) AS job_count,
               coalesce(sum(j.collected_count), 0) AS collected_count,
               coalesce(sum(j.duplicate_count), 0) AS duplicate_count
          FROM collect_target t
          LEFT JOIN collect_job j ON j.target_id = t.target_id AND j.started_at >= %s AND j.started_at < %s
         WHERE t.deleted_at IS NULL AND t.name <> %s   -- 내부 대상(SIEM 자체 기록)은 수집 통계에서 제외
         GROUP BY t.target_id
         ORDER BY t.target_id
        """, (start, end, self_target_name(get_db()))).fetchall()
    return jsonify([r | {'last_collected_at': iso(r['last_collected_at'])} for r in rows])


def _jobs(failed_only):
    start, end = period(default_today=False)
    clauses, args = [], []
    if failed_only:
        clauses.append("j.status IN ('FAIL', 'PARTIAL')")
    if start:
        clauses.append('j.started_at >= %s')
        args.append(start)
    if end:
        clauses.append('j.started_at < %s')
        args.append(end)
    target_id = int_arg('target_id', None)
    if target_id is not None:
        clauses.append('j.target_id = %s')
        args.append(target_id)
    where = (' WHERE ' + ' AND '.join(clauses)) if clauses else ''
    page, size = page_args()
    conn = get_db()
    total = conn.execute(f'SELECT count(*) AS n FROM collect_job j{where}', args).fetchone()['n']
    rows = conn.execute(
        f"""
        SELECT j.job_id, j.target_id, t.name AS target_name, j.collect_method, j.trigger_type,
               j.started_at, j.finished_at, j.status, j.collected_count, j.duplicate_count,
               j.error_cause, j.error_message, j.file_id, f.original_name
          FROM collect_job j
          JOIN collect_target t ON t.target_id = j.target_id
          LEFT JOIN upload_file f ON f.file_id = j.file_id
        {where}
         ORDER BY j.started_at DESC, j.job_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    content = [r | {'started_at': iso(r['started_at']), 'finished_at': iso(r['finished_at'])} for r in rows]
    return jsonify(content=content, total=total, page=page, size=size)


@bp.get('/collect/errors')
def collect_errors():
    return _jobs(failed_only=True)


# ───────────── 수집 이력 (No 50–54) ─────────────

@bp.get('/collect/jobs')
def collect_jobs():
    return _jobs(failed_only=False)


# ───────────── REST API 수집 주기 미리보기 ─────────────

@bp.get('/collect/cron-preview')
def cron_preview():
    expr = (request.args.get('expr') or '').strip()
    if err := cron_error(expr):
        raise ApiError.bad_request(err)
    it = croniter(expr, datetime.now(KST))
    return jsonify(next=[it.get_next(datetime).isoformat(timespec='minutes') for _ in range(3)])

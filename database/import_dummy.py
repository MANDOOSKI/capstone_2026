"""비어 있는 public 스키마에만 더미 덤프를 원자적으로 적재합니다. 삭제하지 않습니다."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from config import connect  # noqa: E402


def main():
    with connect() as connection:
        info = connection.info
        environment = dict(os.environ)
        # 자격 증명은 프로세스 인자가 아닌 환경변수로 전달합니다.
        environment.update(PGHOST=info.host, PGPORT=str(info.port), PGDATABASE=info.dbname,
                           PGUSER=info.user, PGPASSWORD=info.password, PGCLIENTENCODING='UTF8')
        if connection.execute("SELECT count(*) AS count FROM pg_tables WHERE schemaname='public'").fetchone()['count']:
            print('중단: public 스키마에 기존 테이블이 있습니다. 삭제·초기화하지 않았습니다.')
            return 1
    precondition = """SELECT pg_advisory_xact_lock(738261);
DO $$ BEGIN
IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname='public') THEN
RAISE EXCEPTION 'public schema is not empty';
END IF;
END $$;
"""
    with tempfile.TemporaryDirectory(prefix='siem-import-') as directory:
        guard = Path(directory) / 'guard.sql'
        guard.write_text(precondition, encoding='utf-8')
        result = subprocess.run(['psql', '-X', '-w', '--single-transaction', '-v', 'ON_ERROR_STOP=1',
                                 '-f', str(guard), '-f', str(ROOT / 'dummy_data/siem_dummy_20261116.sql')],
                                env=environment, capture_output=True, text=True)
    if result.returncode:
        print('적재 실패: 전체 트랜잭션을 롤백했습니다. 기존 데이터 삭제는 실행하지 않았습니다.')
        print(result.stderr.replace(environment.get('PGPASSWORD') or '\x00', '[비공개]'))
        return 1
    with connect() as connection:
        for table in ('admin_user', 'admin_session', 'login_history', 'admin_audit_log', 'raw_log', 'normalized_event', 'threat_event', 'alert'):
            count = connection.execute(f'SELECT count(*) AS count FROM {table}').fetchone()['count']
            print(f'{table}: {count:,}건')
    print('더미 데이터 적재 완료')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception:
        print('DB 연결 또는 적재 준비에 실패했습니다. .env의 접속 설정과 PostgreSQL 실행 상태를 확인해 주세요.')
        sys.exit(1)

"""프로젝트 루트의 비공개 환경설정을 읽습니다."""
import os
from pathlib import Path

from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / '.env')


def connect():
    options = {'row_factory': dict_row, 'connect_timeout': 5}
    if os.environ.get('DATABASE_URL'):
        return psycopg.connect(os.environ['DATABASE_URL'], **options)
    return psycopg.connect(
        host=os.getenv('DB_HOST', '127.0.0.1'),
        port=os.getenv('DB_PORT', '5432'),
        dbname=os.getenv('DB_NAME', 'siem'),
        user=os.getenv('DB_USER', 'siem'),
        password=os.getenv('DB_PASSWORD', ''),
        **options,
    )

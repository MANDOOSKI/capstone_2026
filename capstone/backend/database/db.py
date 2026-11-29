import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from flask import current_app, g


class Connection(psycopg.Connection):
    """commit 이 성공한 뒤에만 after_commit 콜백(SIEM 자체 기록 등)을 실행하고, rollback 이면 버린다.

    close_db(teardown) 의 commit · rollback 뿐 아니라 라우트 · 오류 처리기의 명시적 commit · rollback 에도
    똑같이 적용된다 (예: ApiError 처리기가 rollback 한 뒤 teardown 이 빈 commit 을 해도 기록이 새지 않는다).
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.after_commit = []

    def commit(self):
        super().commit()
        pending, self.after_commit = self.after_commit, []
        for fn in pending:
            fn()   # selflog._send 는 예외를 내지 않는다

    def rollback(self):
        self.after_commit = []
        super().rollback()


def connect(config):
    """요청 밖(탐지 엔진 스레드 등)에서도 쓰는 연결. 요청 안에서는 get_db() 사용."""
    return Connection.connect(
        host=config["DB_HOST"],
        port=config["DB_PORT"],
        dbname=config["DB_NAME"],
        user=config["DB_USER"],
        password=config["DB_PASSWORD"],
        connect_timeout=5,
        row_factory=dict_row,
    )


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config)
    return g.db


def jsonb(value):
    """dict/list → JSONB 파라미터. None 은 NULL."""
    return None if value is None else Jsonb(value)


def close_db(exc=None):
    db = g.pop("db", None)
    if db is None:
        return
    try:
        if exc is None:
            db.commit()
        else:
            db.rollback()
    finally:
        db.close()


def init_app(app):
    app.teardown_appcontext(close_db)

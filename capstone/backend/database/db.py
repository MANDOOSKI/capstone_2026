import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from flask import current_app, g


def connect(config):
    """요청 밖(탐지 엔진 스레드 등)에서도 쓰는 연결. 요청 안에서는 get_db() 사용."""
    return psycopg.connect(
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

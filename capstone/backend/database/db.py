import psycopg
from psycopg.rows import dict_row
from flask import current_app, g

def get_db():
    if "db" not in g:
        c = current_app.config
        g.db = psycopg.connect(
            host=c["DB_HOST"],
            port=c["DB_PORT"],
            dbname=c["DB_NAME"],
            user=c["DB_USER"],
            password=c["DB_PASSWORD"],
            connect_timeout=5,
            row_factory=dict_row,
        )
    return g.db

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
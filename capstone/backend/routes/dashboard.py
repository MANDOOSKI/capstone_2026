"""6. 통합 대시보드 (기능정의서 No 153–186)."""
from datetime import date, datetime, time, timedelta

import click
from flask import Blueprint, jsonify, request
from psycopg import errors

from database.db import get_db
from routes.logs import limit_time
from services import dashboard
from services.common import KST, ApiError, register_error_handlers

bp = Blueprint('dashboard', __name__, url_prefix='/api/dashboard')
register_error_handlers(bp)


@bp.errorhandler(errors.QueryCanceled)
def query_timeout(e):
    get_db().rollback()
    return jsonify(error='대시보드 조회 시간이 초과되었습니다. 잠시 후 다시 시도하세요.'), 503


# 모든 위젯을 한 번에. 예: GET /api/dashboard?period=24h (1h | 24h | 7d)
@bp.get('')
def dashboard_get():
    conn = get_db()
    limit_time(conn)   # LOGS_QUERY_TIMEOUT_MS
    return jsonify(dashboard.get(conn, request.args.get('period') or dashboard.DEFAULT_PERIOD))


# 내 화면 설정 (없으면 기본값). 모든 역할이 자기 설정만 읽고 바꾼다
@bp.get('/preferences')
def preferences_get():
    return jsonify(dashboard.preferences(get_db()))


# 부분 수정. 본문: {"widgets": {"top_ips": false}, "period": "7d"} (둘 다 선택)
@bp.put('/preferences')
def preferences_put():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError.bad_request('입력값을 확인하세요.')
    return jsonify(dashboard.save_preferences(get_db(), data))


# 시간별 집계 다시 만들기 (늦게 들어온 과거 로그 반영). 날짜는 KST, 종료일 포함
#   flask --app run dashboard-rebuild --from 2026-11-01 --to 2026-11-30
def register_cli(app):
    @app.cli.command('dashboard-rebuild')
    @click.option('--from', 'start', required=True, help='시작일 YYYY-MM-DD (KST)')
    @click.option('--to', 'end', required=True, help='종료일 YYYY-MM-DD (KST, 포함)')
    def rebuild(start, end):
        """stat_event_hourly · stat_raw_hourly 를 기간만큼 다시 집계 (처리 위치는 그대로)."""
        try:
            s, e = date.fromisoformat(start), date.fromisoformat(end)
        except ValueError:
            raise click.ClickException('날짜 형식은 YYYY-MM-DD 입니다.') from None
        if s > e:
            raise click.ClickException('시작일이 종료일보다 늦습니다.')
        try:
            n = dashboard.rebuild(get_db(), datetime.combine(s, time.min, KST),
                                  datetime.combine(e + timedelta(days=1), time.min, KST))
        except ValueError as err:
            raise click.ClickException(str(err)) from None
        click.echo(f'다시 집계 완료: {n}시간')

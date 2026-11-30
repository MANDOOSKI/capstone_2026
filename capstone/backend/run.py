import os

from flask import Flask
from config import Config
from database import db
from routes.main import bp as main_bp
from routes.auth import bp as auth_bp, register_cli
from routes.frontend import bp as frontend_bp
from routes.collect_target import bp as collect_target_bp
from routes.collect import bp as collect_bp
from routes.logs import bp as logs_bp
from routes.detection_rule import bp as detection_rule_bp
from routes.threat_event import bp as threat_event_bp
from routes.alert import bp as alert_bp
from routes.code import bp as code_bp
from routes.analysis import bp as analysis_bp
from routes.dashboard import bp as dashboard_bp, register_cli as register_dashboard_cli
from routes.report import bp as report_bp
from routes.settings import bp as settings_bp, system_bp, register_cli as register_settings_cli

FRONTEND_DIST = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend', 'dist'))


def create_app():
    app = Flask(__name__, static_folder=FRONTEND_DIST, static_url_path='')
    app.config.from_object(Config)
    db.init_app(app)
    # 1. 로그인 및 인증 관리 (전역 인증 가드 포함 — /api/* 로그인 필수)
    app.register_blueprint(auth_bp)
    register_cli(app)
    app.register_blueprint(main_bp)
    app.register_blueprint(frontend_bp)
    app.register_blueprint(collect_target_bp)
    app.register_blueprint(collect_bp)
    app.register_blueprint(logs_bp)
    # 5. 보안 위협 탐지 및 경보 관리
    app.register_blueprint(detection_rule_bp)
    app.register_blueprint(threat_event_bp)
    app.register_blueprint(alert_bp)
    app.register_blueprint(code_bp)
    # 4. 로그 분석 및 위험 등급 관리
    app.register_blueprint(analysis_bp)
    # 6. 통합 대시보드
    app.register_blueprint(dashboard_bp)
    register_dashboard_cli(app)
    # 7. 보고서 관리
    app.register_blueprint(report_bp)
    # 8. 시스템 설정
    app.register_blueprint(settings_bp)
    app.register_blueprint(system_bp)
    register_settings_cli(app)
    if app.config['APP_PROFILE'] == 'dev':
        from routes.dev_detect import bp as dev_detect_bp
        app.register_blueprint(dev_detect_bp)
    # 영역5 보강 D3: 탐지 엔진은 별도 프로세스(python -m detector). 웹은 탐지하지 않는다 (dev 수동 실행: services.detect.run_once)

    return app

app = create_app()

if __name__ == '__main__':
    app.run(host=app.config['APP_HOST'], port=app.config['APP_PORT'], debug=app.config['APP_DEBUG'])

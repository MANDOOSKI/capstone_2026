import os

from flask import Flask
from config import Config
from database import db
from routes.main import bp as main_bp
from routes.frontend import bp as frontend_bp
from routes.collect_target import bp as collect_target_bp
from routes.detection_rule import bp as detection_rule_bp
from routes.threat_event import bp as threat_event_bp
from routes.alert import bp as alert_bp
from routes.code import bp as code_bp
from services import detect

FRONTEND_DIST = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend', 'dist'))


def create_app():
    app = Flask(__name__, static_folder=FRONTEND_DIST, static_url_path='')
    app.config.from_object(Config)
    db.init_app(app)
    app.register_blueprint(main_bp)
    app.register_blueprint(frontend_bp)
    app.register_blueprint(collect_target_bp)
    # 5. 보안 위협 탐지 및 경보 관리
    app.register_blueprint(detection_rule_bp)
    app.register_blueprint(threat_event_bp)
    app.register_blueprint(alert_bp)
    app.register_blueprint(code_bp)
    if app.config['APP_PROFILE'] == 'dev':
        from routes.dev_detect import bp as dev_detect_bp
        app.register_blueprint(dev_detect_bp)
    detect.init_app(app)

    return app

app = create_app()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=31345, debug=True)

import os

from flask import Flask
from config import Config
from database import db
from routes.main import bp as main_bp
from routes.frontend import bp as frontend_bp
from routes.collect_target import bp as collect_target_bp

FRONTEND_DIST = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend', 'dist'))


def create_app():
    app = Flask(__name__, static_folder=FRONTEND_DIST, static_url_path='')
    app.config.from_object(Config)
    db.init_app(app)
    app.register_blueprint(main_bp)
    app.register_blueprint(frontend_bp)
    app.register_blueprint(collect_target_bp)

    return app

app = create_app()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=31345, debug=True)
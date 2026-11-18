from flask import Flask
from config import Config
from database import db
from routes.main import bp as main_bp


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    db.init_app(app)
    app.register_blueprint(main_bp)
    return app


app = create_app()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=31345, debug=True)

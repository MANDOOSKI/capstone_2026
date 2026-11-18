from flask import Blueprint, current_app

bp = Blueprint('frontend', __name__)


@bp.get('/')
def index():
    return current_app.send_static_file('index.html')
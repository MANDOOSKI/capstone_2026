from flask import Blueprint, jsonify

from database.db import get_db

bp = Blueprint('main', __name__, url_prefix='/api')

@bp.get('/health')
def health():
    get_db().execute('SELECT 1')
    return jsonify(status='ok')
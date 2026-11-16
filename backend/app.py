from flask import Flask, jsonify, render_template
from flask_cors import CORS
from models import db, ParseRule, RawLog, ThreatEvent
from routes.log_routes import log_bp
from routes.analysis_routes import analysis_bp

app = Flask(__name__)
CORS(app)

# 포트 번호가 5433인 경우 설정 예시
# 기존에 적었던 주소 앞에 +psycopg2를 붙여줍니다
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql+psycopg2://postgres:1234@localhost:5433/sungsu_siem"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)
app.register_blueprint(log_bp)
app.register_blueprint(analysis_bp)

def seed_initial_data():
    if ParseRule.query.first():
        return
    rule1 = ParseRule(
        rule_name="SSH 로그인 실패 감지",
        log_type="SSH",
        regex_pattern=r"Failed password for (?P<user_account>\S+) from (?P<source_ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)",
        event_type="SSH_LOGIN_FAIL",
        default_severity="HIGH"
    )
    raw1 = RawLog(
        log_type="SSH",
        source_host="web-server-01",
        raw_message="Nov 16 22:05:00 web-server-01 sshd[1024]: Failed password for root from 192.168.1.55 port 51234 ssh2"
    )
    raw2 = RawLog(
        log_type="SSH",
        source_host="web-server-01",
        raw_message="Nov 16 22:06:00 web-server-01 sshd[1025]: Unknown malformed packet dropped"
    )
    threat1 = ThreatEvent(
        threat_no="EVT-20261116-0001",
        title="외부 IP로부터 반복적인 SSH 무차별 대입 시도",
        source_ip="192.168.1.55",
        user_account="root",
        severity="HIGH"
    )
    db.session.add_all([rule1, raw1, raw2, threat1])
    db.session.commit()

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "project": "sungsu", "framework": "Python + Flask"})

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        seed_initial_data()
    app.run(host="0.0.0.0", port=5000, debug=True)

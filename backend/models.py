from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

def utc_now():
    return datetime.now(timezone.utc)

class RawLog(db.Model):
    __tablename__ = "raw_log"
    raw_log_id = db.Column(db.Integer, primary_key=True)
    log_type = db.Column(db.String(50), nullable=False)
    source_host = db.Column(db.String(100), nullable=False)
    raw_message = db.Column(db.Text, nullable=False)
    collected_at = db.Column(db.DateTime, default=utc_now)

class ParseRule(db.Model):
    __tablename__ = "parse_rule"
    rule_id = db.Column(db.Integer, primary_key=True)
    rule_name = db.Column(db.String(100), nullable=False)
    log_type = db.Column(db.String(50), nullable=False)
    regex_pattern = db.Column(db.Text, nullable=False)
    event_type = db.Column(db.String(50), nullable=False)
    default_severity = db.Column(db.String(20), default="INFO")
    is_active = db.Column(db.Boolean, default=True)

class ParseResult(db.Model):
    __tablename__ = "parse_result"
    result_id = db.Column(db.Integer, primary_key=True)
    raw_log_id = db.Column(db.Integer, db.ForeignKey("raw_log.raw_log_id"), nullable=False)
    rule_id = db.Column(db.Integer, db.ForeignKey("parse_rule.rule_id"), nullable=True)
    status = db.Column(db.String(20), nullable=False)
    error_message = db.Column(db.Text, nullable=True)
    parsed_at = db.Column(db.DateTime, default=utc_now)

class NormalizedEvent(db.Model):
    __tablename__ = "normalized_event"
    event_id = db.Column(db.Integer, primary_key=True)
    raw_log_id = db.Column(db.Integer, db.ForeignKey("raw_log.raw_log_id"), nullable=False)
    event_type = db.Column(db.String(50), nullable=False)
    event_time = db.Column(db.DateTime, nullable=False)
    source_ip = db.Column(db.String(50), nullable=True)
    user_account = db.Column(db.String(100), nullable=True)
    host_name = db.Column(db.String(100), nullable=True)
    severity = db.Column(db.String(20), default="INFO")
    extra_json = db.Column(db.Text, nullable=True)

class ThreatEvent(db.Model):
    __tablename__ = "threat_event"
    threat_id = db.Column(db.Integer, primary_key=True)
    threat_no = db.Column(db.String(50), unique=True, nullable=False)
    title = db.Column(db.String(200), nullable=False)
    source_ip = db.Column(db.String(50), nullable=True)
    user_account = db.Column(db.String(100), nullable=True)
    severity = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), default="OPEN")
    detected_at = db.Column(db.DateTime, default=utc_now)

class SeverityOverride(db.Model):
    __tablename__ = "severity_override"
    override_id = db.Column(db.Integer, primary_key=True)
    threat_id = db.Column(db.Integer, db.ForeignKey("threat_event.threat_id"), nullable=False)
    previous_severity = db.Column(db.String(20), nullable=False)
    requested_severity = db.Column(db.String(20), nullable=False)
    reason = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default="PENDING")
    requested_at = db.Column(db.DateTime, default=utc_now)
    reviewed_at = db.Column(db.DateTime, nullable=True)

import re
import json
from flask import Blueprint, request, jsonify
from models import db, RawLog, ParseRule, ParseResult, NormalizedEvent

log_bp = Blueprint("logs", __name__, url_prefix="/api/logs")

# [규칙 관리] 파싱 규칙 목록 조회 및 등록 (CRUD)
@log_bp.route("/rules", methods=["GET"])
def get_parse_rules():
    rules = ParseRule.query.order_by(ParseRule.rule_id.asc()).all()
    return jsonify([{
        "rule_id": r.rule_id,
        "rule_name": r.rule_name,
        "log_type": r.log_type,
        "regex_pattern": r.regex_pattern,
        "event_type": r.event_type,
        "default_severity": r.default_severity,
        "is_active": r.is_active
    } for r in rules])

@log_bp.route("/rules", methods=["POST"])
def create_parse_rule():
    data = request.get_json()
    rule = ParseRule(
        rule_name=data["rule_name"],
        log_type=data["log_type"],
        regex_pattern=data["regex_pattern"],
        event_type=data["event_type"],
        default_severity=data.get("default_severity", "INFO"),
        is_active=data.get("is_active", True)
    )
    db.session.add(rule)
    db.session.commit()
    return jsonify({"rule_id": rule.rule_id, "message": "파싱 규칙 등록 완료"}), 201

@log_bp.route("/rules/<int:rule_id>", methods=["PUT"])
def update_parse_rule(rule_id):
    rule = ParseRule.query.get_or_404(rule_id)
    data = request.get_json()
    rule.rule_name = data.get("rule_name", rule.rule_name)
    rule.regex_pattern = data.get("regex_pattern", rule.regex_pattern)
    rule.event_type = data.get("event_type", rule.event_type)
    rule.default_severity = data.get("default_severity", rule.default_severity)
    rule.is_active = data.get("is_active", rule.is_active)
    db.session.commit()
    return jsonify({"rule_id": rule.rule_id, "message": "파싱 규칙 수정 완료"})

# [WBS 3] 원본 로그 수집 (수집과 동시에 자동 파싱 수행)
@log_bp.route("/raw", methods=["POST"])
def ingest_raw_log():
    data = request.get_json()
    raw = RawLog(
        log_type=data["log_type"],
        source_host=data["source_host"],
        raw_message=data["raw_message"]
    )
    db.session.add(raw)
    db.session.commit()

    # 등록 즉시 활성 규칙 대조하여 자동 파싱(정규화) 시도
    rules = ParseRule.query.filter_by(log_type=raw.log_type, is_active=True).all()
    matched_data = None
    matched_rule = None

    for rule in rules:
        m = re.search(rule.regex_pattern, raw.raw_message)
        if m:
            matched_data = m.groupdict()
            matched_rule = rule
            break

    if not matched_data:
        fail_res = ParseResult(
            raw_log_id=raw.raw_log_id,
            status="FAIL",
            error_message="일치하는 활성 파싱 규칙이 없습니다."
        )
        db.session.add(fail_res)
    else:
        norm_event = NormalizedEvent(
            raw_log_id=raw.raw_log_id,
            event_type=matched_rule.event_type,
            event_time=raw.collected_at,
            source_ip=matched_data.get("source_ip"),
            user_account=matched_data.get("user_account"),
            host_name=matched_data.get("host_name") or raw.source_host,
            severity=matched_rule.default_severity,
            extra_json=json.dumps(matched_data, ensure_ascii=False)
        )
        db.session.add(norm_event)
        success_res = ParseResult(
            raw_log_id=raw.raw_log_id,
            rule_id=matched_rule.rule_id,
            status="SUCCESS"
        )
        db.session.add(success_res)
    
    db.session.commit()
    return jsonify({"raw_log_id": raw.raw_log_id, "auto_parsed": bool(matched_data)}), 201

@log_bp.route("/raw", methods=["GET"])
def search_raw_logs():
    log_type = request.args.get("log_type")
    keyword = request.args.get("keyword")
    query = RawLog.query
    if log_type:
        query = query.filter(RawLog.log_type == log_type)
    if keyword:
        query = query.filter(RawLog.raw_message.contains(keyword))
    logs = query.order_by(RawLog.collected_at.desc()).limit(100).all()
    return jsonify([{
        "raw_log_id": l.raw_log_id,
        "log_type": l.log_type,
        "source_host": l.source_host,
        "raw_message": l.raw_message,
        "collected_at": l.collected_at.isoformat()
    } for l in logs])

@log_bp.route("/parse-errors", methods=["GET"])
def get_parse_errors():
    errors = ParseResult.query.filter_by(status="FAIL").order_by(ParseResult.parsed_at.desc()).all()
    return jsonify([{
        "result_id": e.result_id,
        "raw_log_id": e.raw_log_id,
        "error_message": e.error_message,
        "parsed_at": e.parsed_at.isoformat()
    } for e in errors])

@log_bp.route("/normalized", methods=["GET"])
def get_normalized_events():
    severity = request.args.get("severity")
    source_ip = request.args.get("source_ip")
    query = NormalizedEvent.query
    if severity:
        query = query.filter_by(severity=severity)
    if source_ip:
        query = query.filter_by(source_ip=source_ip)
    events = query.order_by(NormalizedEvent.event_time.desc()).limit(100).all()
    return jsonify([{
        "event_id": ev.event_id,
        "raw_log_id": ev.raw_log_id,
        "event_type": ev.event_type,
        "event_time": ev.event_time.isoformat(),
        "source_ip": ev.source_ip,
        "user_account": ev.user_account,
        "host_name": ev.host_name,
        "severity": ev.severity,
        "extra": json.loads(ev.extra_json) if ev.extra_json else {}
    } for ev in events])

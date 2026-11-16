from flask import Blueprint, request, jsonify
from models import db, NormalizedEvent, ThreatEvent, SeverityOverride

analysis_bp = Blueprint("analysis", __name__, url_prefix="/api/analysis")

@analysis_bp.route("/threats", methods=["GET"])
def get_threat_events():
    threats = ThreatEvent.query.order_by(ThreatEvent.detected_at.desc()).all()
    return jsonify([{
        "threat_id": t.threat_id,
        "threat_no": t.threat_no,
        "title": t.title,
        "source_ip": t.source_ip,
        "severity": t.severity,
        "status": t.status,
        "detected_at": t.detected_at.isoformat()
    } for t in threats])

@analysis_bp.route("/threats/<int:threat_id>/status", methods=["PATCH"])
def update_threat_status(threat_id):
    data = request.get_json()
    threat = ThreatEvent.query.get_or_404(threat_id)
    if "status" in data:
        threat.status = data["status"]
        db.session.commit()
    return jsonify({"message": "위협 처리 상태가 변경되었습니다."})

@analysis_bp.route("/correlate", methods=["GET"])
def correlate_logs():
    source_ip = request.args.get("source_ip")
    if not source_ip:
        return jsonify({"summary": ["출발지 IP가 입력되지 않았습니다."]}), 400
    
    events = NormalizedEvent.query.filter_by(source_ip=source_ip).order_by(NormalizedEvent.event_time.asc()).all()
    if not events:
        return jsonify({"summary": [f"IP [{source_ip}]에 대한 연관 정규화 이벤트가 없습니다."]})
    
    summary = [
        f"1. IP [{source_ip}] 대상을 중심으로 총 {len(events)}건의 정규화 이벤트가 탐지되었습니다.",
        f"2. 최초 감지된 이벤트 유형은 [{events[0].event_type}]이며, 최근 시각은 [{events[-1].event_time.strftime('%H:%M:%S')}]입니다.",
        f"3. 반복적인 접근 시도가 확인되어 심층 모니터링이 권장됩니다."
    ]
    return jsonify({"summary": summary})

@analysis_bp.route("/severity-override", methods=["POST"])
def request_severity_override():
    data = request.get_json()
    threat_id = data["threat_id"]
    
    # 해당 위협의 기존 등급을 먼저 조회합니다.
    threat = ThreatEvent.query.get_or_404(threat_id)
    
    override = SeverityOverride(
        threat_id=threat_id,
        previous_severity=threat.severity, # <-- 기존 등급을 채워 넣음
        requested_severity=data["requested_severity"],
        reason=data.get("reason", "분석가 수동 재정의"),
        status="PENDING"
    )
    db.session.add(override)
    db.session.commit()
    return jsonify({"override_id": override.override_id, "message": "위험 등급 재정의 요청 완료"}), 201

@analysis_bp.route("/severity-override/<int:override_id>/approve", methods=["POST"])
def approve_severity_override(override_id):
    override = SeverityOverride.query.get_or_404(override_id)
    override.status = "APPROVED"
    
    threat = ThreatEvent.query.get(override.threat_id)
    if threat:
        threat.severity = override.requested_severity
        
    db.session.commit()
    return jsonify({"message": "위험 등급 재정의가 승인 및 반영되었습니다."})

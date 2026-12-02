
from database import initialize_database, save_incident

initialize_database()

sample_alerts = [
    {
        "incident_id": "INC-001",
        "timestamp": "2026-11-30 10:00:00",
        "source_ip": "192.168.1.10",
        "event_type": "brute_force",
        "description": "Repeated login failures",
        "evidence": "12 failed login attempts",
        "risk_score": 85,
        "severity": "High",
        "investigation": "Repeated authentication failures detected.",
        "recommended_action": "Simulated rate limiting",
        "status": "Pending"
    },
    {
        "incident_id": "INC-002",
        "timestamp": "2026-11-30 10:05:00",
        "source_ip": "192.168.1.20",
        "event_type": "suspicious_http",
        "description": "Prepared suspicious HTTP event",
        "evidence": "Rule-based HTTP pattern match",
        "risk_score": 95,
        "severity": "Critical",
        "investigation": "The prepared event matches a suspicious pattern.",
        "recommended_action": "Analyst investigation",
        "status": "Pending"
    },
    {
        "incident_id": "INC-003",
        "timestamp": "2026-11-30 10:10:00",
        "source_ip": "192.168.1.30",
        "event_type": "network_anomaly",
        "description": "Unusual flow pattern",
        "evidence": "Anomaly detector flagged the record",
        "risk_score": 55,
        "severity": "Medium",
        "investigation": "The record differs from the baseline.",
        "recommended_action": "Review network flow",
        "status": "Investigated"
    },
    {
        "incident_id": "INC-004",
        "timestamp": "2026-11-30 10:15:00",
        "source_ip": "192.168.1.40",
        "event_type": "normal",
        "description": "Normal sample event",
        "evidence": "No suspicious rule triggered",
        "risk_score": 10,
        "severity": "Low",
        "investigation": "No major suspicious indicator found.",
        "recommended_action": "No action",
        "status": "Resolved"
    }
]

for alert in sample_alerts:
    save_incident(alert)

print("Sample incidents inserted successfully.")

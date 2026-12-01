
from database import (
    initialize_database,
    save_incident,
    get_all_incidents,
    update_incident_status,
    save_response,
    get_all_responses
)

initialize_database()

sample_alert = {
    "incident_id": "INC-TEST-001",
    "timestamp": "2026-11-30 20:00:00",
    "source_ip": "192.168.1.10",
    "event_type": "brute_force",
    "description": "Repeated login failures",
    "evidence": "12 failed login attempts",
    "risk_score": 85,
    "severity": "High",
    "investigation": "Possible repeated authentication abuse",
    "recommended_action": "Simulated rate limiting",
    "status": "Pending"
}

save_incident(sample_alert)

print("Incidents:")
print(get_all_incidents())

update_incident_status("INC-TEST-001", "Approved")

save_response(
    incident_id="INC-TEST-001",
    action="Simulated rate limiting",
    approved="Approved",
    execution_status="Simulated successfully",
    timestamp="2026-11-30 20:05:00"
)

print("\nResponses:")
print(get_all_responses())

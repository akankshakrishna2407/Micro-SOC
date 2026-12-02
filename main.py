
"""
MicroSOC - Main Integration Workflow

Connects alert schema, database, AI investigation,
and simulated incident response.
"""

from alert_schema import create_alert

from database import (
    initialize_database,
    save_alert,
    get_alert_by_id,
    update_alert_ai_analysis,
    update_alert_response
)

from agents import analyze_alert
from response import process_alert


def run_workflow(alert):

    # Step 1: Convert Alert object into dictionary
    if hasattr(alert, "to_dict"):
        alert = alert.to_dict()

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary or Alert object.")

    # Step 2: Initialize database
    initialize_database()

    # Step 3: Save alert
    save_alert(alert)

    # Step 4: Retrieve saved alert
    saved_alert = get_alert_by_id(alert["alert_id"])

    if saved_alert is None:
        raise RuntimeError("Alert could not be retrieved from database.")

    # Step 5: Real Gemini AI investigation
    ai_result = analyze_alert(saved_alert)

    # Step 6: Save actual Gemini results in SQLite
    ai_saved = update_alert_ai_analysis(
        alert["alert_id"],
        ai_result["investigation"],
        ai_result["severity"],
        ai_result["recommendation"]
    )

    if not ai_saved:
        raise RuntimeError("Could not save AI investigation results.")

    # Step 7: Use AI severity for response generation
    alert_for_response = saved_alert.copy()

    allowed_severities = {"Low", "Medium", "High", "Critical"}

    if ai_result["severity"] in allowed_severities:
        alert_for_response["severity"] = ai_result["severity"]

    # Step 8: Generate simulated incident response
    response_result = process_alert(alert_for_response)

    # Step 9: Save recommended response and status
    success = update_alert_response(
        alert["alert_id"],
        response_result["recommended_action"],
        response_result["status"]
    )

    if not success:
        raise RuntimeError("Could not update alert response.")

    # Step 10: Retrieve final database record
    final_alert = get_alert_by_id(alert["alert_id"])

    return {
        "alert": final_alert,
        "investigation": ai_result["investigation"],
        "ai_severity": ai_result["severity"],
        "ai_recommendation": ai_result["recommendation"],
        "recommended_action": response_result["recommended_action"],
        "workflow_status": "Completed"
    }


if __name__ == "__main__":

    initialize_database()

    sample_alert = create_alert(
        source_ip="192.168.1.5",
        destination_ip="10.0.0.8",
        attack_type="Brute Force",
        severity="High",
        confidence=0.95,
        description="Multiple failed login attempts detected",
        raw_log={"event": "failed_login"}
    )

    result = run_workflow(sample_alert)

    print("\n===== MICROSOC WORKFLOW RESULT =====")
    print("Investigation:", result["investigation"])
    print("AI Severity:", result["ai_severity"])
    print("AI Recommendation:", result["ai_recommendation"])
    print("Response:", result["recommended_action"])
    print("Workflow Status:", result["workflow_status"])

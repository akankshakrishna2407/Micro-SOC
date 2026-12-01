# response.py

"""
Simulated incident response module for MicroSOC.

This module generates recommended actions for security alerts.
It does NOT perform real actions on the system.
"""


def get_recommendation(attack_type, severity):
    """
    Return a recommended action based on attack type and severity.
    """

    attack_type = str(attack_type).strip().lower()
    severity = str(severity).strip().capitalize()

    recommendations = {
        "port scan": (
            "Review the source IP, inspect connection patterns, "
            "and consider restricting suspicious traffic."
        ),
        "brute force": (
            "Review failed login attempts, verify account activity, "
            "and consider temporarily restricting the source."
        ),
        "ddos": (
            "Review traffic volume, check service availability, "
            "and consider activating traffic filtering."
        ),
        "malware": (
            "Investigate the affected system, review suspicious files, "
            "and consider isolating the host."
        ),
        "sql injection": (
            "Inspect affected application requests, review database logs, "
            "and check input validation."
        ),
        "phishing": (
            "Review the suspicious message, verify affected accounts, "
            "and consider blocking the sender."
        ),
    }

    action = recommendations.get(
        attack_type,
        "Investigate the alert, review associated logs, "
        "and verify whether the activity is malicious."
    )

    severity_guidance = {
        "Critical": "Prioritize immediate investigation.",
        "High": "Investigate as soon as possible.",
        "Medium": "Investigate during the current monitoring cycle.",
        "Low": "Monitor the activity and review if it repeats.",
    }

    priority = severity_guidance.get(
        severity,
        "Review the alert and verify its severity."
    )

    return f"{priority} {action}"


def generate_response(alert):
    """
    Generate a simulated response for an alert.

    Accepts either an Alert object or a dictionary.

    Returns a dictionary containing the recommended action
    and simulated response status.
    """

    if hasattr(alert, "to_dict"):
        alert = alert.to_dict()

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary or Alert object.")

    attack_type = alert.get("attack_type")
    severity = alert.get("severity")

    if not attack_type:
        raise ValueError("Alert must contain an attack_type.")

    if not severity:
        raise ValueError("Alert must contain a severity.")

    recommended_action = get_recommendation(
        attack_type,
        severity
    )

    return {
        "alert_id": alert.get("alert_id"),
        "attack_type": attack_type,
        "severity": severity,
        "recommended_action": recommended_action,
        "response_status": "Simulated",
        "message": (
            "Response recommendation generated successfully. "
            "No real system action was performed."
        ),
    }


def process_alert(alert):
    """
    Generate a response and update the alert object/dictionary.

    This function does not execute any real response action.
    """

    result = generate_response(alert)

    if hasattr(alert, "to_dict"):
        alert = alert.to_dict()

    updated_alert = alert.copy()

    updated_alert["recommended_action"] = result["recommended_action"]
    updated_alert["response_status"] = result["response_status"]

    return updated_alert
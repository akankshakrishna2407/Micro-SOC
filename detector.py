
import pandas as pd


def detect_threats(logs):
    alerts = []

    for _, row in logs.iterrows():
        message = str(row["message"]).lower()
        event_type = str(row["event_type"]).lower()
        failed_attempts = row["failed_attempts"]

        # Rule 1: Detect possible brute-force login attempts
        if failed_attempts >= 5:
            alerts.append({
                "source_ip": row["source_ip"],
                "threat_type": "Brute Force Attack",
                "severity": "High",
                "description": f"{failed_attempts} failed login attempts detected",
                "timestamp": row["timestamp"]
            })

        # Rule 2: Detect suspicious web attack patterns
        suspicious_patterns = [
            "sql injection",
            "xss",
            "script",
            "malicious"
        ]

        if event_type == "http" and any(
            pattern in message for pattern in suspicious_patterns
        ):
            alerts.append({
                "source_ip": row["source_ip"],
                "threat_type": "Web Attack",
                "severity": "High",
                "description": "Suspicious web activity detected",
                "timestamp": row["timestamp"]
            })

        # Rule 3: Detect unusual network traffic
        if event_type == "network" and (
            "unusual" in message
            or "spike" in message
            or "high network traffic" in message
        ):
            alerts.append({
                "source_ip": row["source_ip"],
                "threat_type": "Unusual Network Traffic",
                "severity": "Medium",
                "description": "Unusual network traffic pattern detected",
                "timestamp": row["timestamp"]
            })

    return pd.DataFrame(alerts)


if __name__ == "__main__":
    from data_loader import load_logs

    logs = load_logs("data/sample_logs.csv")
    alerts = detect_threats(logs)

    print("\nMICROSOC - THREAT DETECTION")
    print("--------------------------")
    print("Total logs analysed:", len(logs))
    print("Total threats detected:", len(alerts))

    if not alerts.empty:
        print("\nDetected security alerts:")
        print(alerts.to_string(index=False))
        alerts.to_csv("data/detected_alerts.csv", index=False)
        print("\nAlerts saved to data/detected_alerts.csv")
    else:
        print("\nNo threats detected.")

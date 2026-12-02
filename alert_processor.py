
import pandas as pd
from pathlib import Path

from data_loader import load_logs
from detector import detect_threats
from ml_detector import detect_anomalies


def build_structured_alerts(logs):

    # Run both detection systems
    rule_alerts = detect_threats(logs)
    ml_results = detect_anomalies(logs)

    alerts = []

    # Add rule-based alerts
    if not rule_alerts.empty:
        for _, row in rule_alerts.iterrows():
            alerts.append({
                "source_ip": row["source_ip"],
                "timestamp": row["timestamp"],
                "threat_type": row["threat_type"],
                "severity": row["severity"],
                "description": row["description"],
                "detection_source": "Rule-Based",
                "anomaly_score": None,
                "status": "New"
            })

    # Add ML-detected anomalies
    anomalies = ml_results[
        ml_results["anomaly_status"] == "Anomaly"
    ]

    for _, row in anomalies.iterrows():
        alerts.append({
            "source_ip": row["source_ip"],
            "timestamp": row["timestamp"],
            "threat_type": "ML Anomaly",
            "severity": "Medium",
            "description": "Unusual activity identified by Isolation Forest",
            "detection_source": "Machine Learning",
            "anomaly_score": row["anomaly_score"],
            "status": "New"
        })

    # Convert to a structured DataFrame
    columns = [
        "alert_id",
        "source_ip",
        "timestamp",
        "threat_type",
        "severity",
        "description",
        "detection_source",
        "anomaly_score",
        "status"
    ]

    structured = pd.DataFrame(alerts)

    if structured.empty:
        return pd.DataFrame(columns=columns)

    structured.insert(
        0,
        "alert_id",
        [f"MSOC-{i:04d}" for i in range(1, len(structured) + 1)]
    )

    return structured[columns]


if __name__ == "__main__":

    logs = load_logs("data/sample_logs.csv")

    final_alerts = build_structured_alerts(logs)

    print("\nMICROSOC - STRUCTURED ALERT GENERATION")
    print("--------------------------------------")
    print("Total logs analysed:", len(logs))
    print("Total alerts generated:", len(final_alerts))

    if not final_alerts.empty:
        print("\nFinal structured alerts:")
        print(final_alerts.to_string(index=False))

    # Create output directory if needed
    Path("data").mkdir(exist_ok=True)

    # Save CSV output
    final_alerts.to_csv(
        "data/structured_alerts.csv",
        index=False
    )

    # Save JSON output for AI agent integration
    final_alerts.to_json(
        "data/structured_alerts.json",
        orient="records",
        date_format="iso",
        indent=2
    )

    print("\nSaved successfully:")
    print("data/structured_alerts.csv")
    print("data/structured_alerts.json")

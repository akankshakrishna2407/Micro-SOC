
import pandas as pd
from sklearn.ensemble import IsolationForest


def detect_anomalies(logs, contamination=0.2):
    if len(logs) < 2:
        raise ValueError("At least 2 log records are required.")

    # Create numerical features for machine learning
    features = pd.DataFrame(index=logs.index)

    features["failed_attempts"] = pd.to_numeric(
        logs["failed_attempts"], errors="coerce"
    ).fillna(0)

    features["message_length"] = (
        logs["message"].fillna("").astype(str).str.len()
    )

    features["suspicious_keyword"] = (
        logs["message"]
        .fillna("")
        .astype(str)
        .str.lower()
        .str.contains(
            "sql injection|xss|script|malicious|unusual|spike",
            regex=True
        )
        .astype(int)
    )

    # Convert event types into numerical columns
    event_features = pd.get_dummies(
        logs["event_type"].fillna("unknown"),
        prefix="event",
        dtype=int
    )

    features = pd.concat([features, event_features], axis=1)

    # Train Isolation Forest model
    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42
    )

    predictions = model.fit_predict(features)

    # -1 means anomaly; 1 means normal
    results = logs[
        ["timestamp", "source_ip", "event_type", "message"]
    ].copy()

    results["anomaly_status"] = [
        "Anomaly" if prediction == -1 else "Normal"
        for prediction in predictions
    ]

    # Higher score means more unusual
    results["anomaly_score"] = -model.decision_function(features)

    return results


if __name__ == "__main__":
    from data_loader import load_logs

    logs = load_logs("data/sample_logs.csv")
    results = detect_anomalies(logs)

    print("\nMICROSOC - ML ANOMALY DETECTION")
    print("--------------------------------")
    print("Total logs analysed:", len(logs))
    print(
        "Anomalies detected:",
        (results["anomaly_status"] == "Anomaly").sum()
    )

    print("\nDetection results:")
    print(results.to_string(index=False))

    results.to_csv("data/ml_anomalies.csv", index=False)

    print("\nResults saved to data/ml_anomalies.csv")

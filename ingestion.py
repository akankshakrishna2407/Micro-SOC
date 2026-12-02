
from pathlib import Path
import json
import uuid

import pandas as pd

from data_loader import load_logs
from detector import detect_threats
from ml_detector import detect_anomalies
from alert_schema import create_alert

from database import (
    initialize_database,
    save_alert,
    get_all_alerts,
    get_alert_by_id
)


# =====================================================
# CONFIGURATION
# =====================================================

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_LOG_PATH = BASE_DIR / "data" / "sample_logs.csv"


# =====================================================
# HELPER FUNCTIONS
# =====================================================

def normalize_timestamp(value):

    timestamp = pd.to_datetime(value, errors="coerce")

    if pd.isna(timestamp):
        return str(value)

    return timestamp.isoformat()


def convert_row_to_dict(row):

    result = {}

    for key, value in row.items():

        if pd.isna(value):
            result[key] = None

        elif hasattr(value, "isoformat"):
            result[key] = value.isoformat()

        elif hasattr(value, "item"):
            result[key] = value.item()

        else:
            result[key] = value

    return result


def create_stable_alert_id(alert):

    fingerprint = json.dumps(
        {
            "source_ip": alert["source_ip"],
            "timestamp": alert["timestamp"],
            "attack_type": alert["attack_type"],
            "description": alert["description"]
        },
        sort_keys=True
    )

    return str(
        uuid.uuid5(uuid.NAMESPACE_URL, fingerprint)
    )


# =====================================================
# MAIN LOG PROCESSING FUNCTION
# =====================================================


def process_sample_logs():

    initialize_database()

    print("\n========== MICROSOC DETECTION STARTED ==========")

    # STEP 1: LOAD LOGS

    logs = load_logs(SAMPLE_LOG_PATH)

    print("Logs loaded:", len(logs))

    if logs.empty:
        print("No logs found.")

        return {
            "logs_loaded": 0,
            "rule_detections": 0,
            "ml_detections": 0,
            "generated_alerts": 0,
            "new_alerts": 0
        }

    # STEP 2: STORE ORIGINAL LOG INFORMATION

    original_logs = {}

    for _, row in logs.iterrows():

        key = (
            str(row["source_ip"]),
            normalize_timestamp(row["timestamp"])
        )

        original_logs[key] = convert_row_to_dict(row)

    # STEP 3: RULE-BASED DETECTION

    rule_results = detect_threats(logs)

    print("Rule detections:", len(rule_results))

    # STEP 4: ML ANOMALY DETECTION

    if len(logs) >= 2:
        ml_results = detect_anomalies(logs)
    else:
        ml_results = pd.DataFrame()

    # STEP 5: CONVERT RULE DETECTIONS INTO ALERTS

    generated = []
    rule_keys = set()

    for _, detection in rule_results.iterrows():

        source_ip = str(detection["source_ip"])

        timestamp = normalize_timestamp(
            detection["timestamp"]
        )

        key = (source_ip, timestamp)
        rule_keys.add(key)

        raw_log = original_logs.get(key, {})

        alert = create_alert(
            source_ip=source_ip,
            destination_ip="Unknown",
            attack_type=str(detection["threat_type"]),
            severity=str(detection["severity"]),
            confidence=0.95,
            description=str(detection["description"]),
            timestamp=timestamp,
            raw_log=raw_log
        )

        alert_dict = alert.to_dict()

        alert_dict["alert_id"] = create_stable_alert_id(
            alert_dict
        )

        generated.append(alert_dict)

        # STEP 6: SELECT ML ANOMALIES

    ml_detection_count = 0

    if not ml_results.empty:

        anomaly_rows = ml_results[
            ml_results["anomaly_status"] == "Anomaly"
        ]

    else:
        anomaly_rows = pd.DataFrame()

    # STEP 7: CONVERT ML ANOMALIES INTO ALERTS

    ml_detection_count = 0

    if not anomaly_rows.empty:

        for _, detection in anomaly_rows.iterrows():

            source_ip = str(detection["source_ip"])

            timestamp = normalize_timestamp(
                detection["timestamp"]
            )

            key = (source_ip, timestamp)

            # Avoid duplicate events detected by rules

            if key in rule_keys:
                print("ML anomaly skipped due to rule overlap:", key)
                continue

            raw_log = original_logs.get(key, {})

            score = detection.get("anomaly_score", 0)

            alert = create_alert(
                source_ip=source_ip,
                destination_ip="Unknown",
                attack_type="ML Network Anomaly",
                severity="Medium",
                confidence=0.70,
                description=(
                    "ML anomaly detector identified unusual network "
                    f"activity. Message: {detection.get('message', '')}. "
                    f"Anomaly score: {score}"
                ),
                timestamp=timestamp,
                raw_log=raw_log
            )

            alert_dict = alert.to_dict()

            alert_dict["alert_id"] = create_stable_alert_id(
                alert_dict
            )

            generated.append(alert_dict)

            ml_detection_count += 1

    # STEP 8: CHECK EXISTING DATABASE ALERTS

    existing_alerts = get_all_alerts()

    existing_ids = {
        alert["alert_id"]
        for alert in existing_alerts
    }

    print("\n========== DATABASE DEBUG ==========")
    print("Existing alerts in database:", len(existing_ids))
    print(
        "Generated alert IDs:",
        [alert["alert_id"] for alert in generated]
    )
    print("Existing alert IDs:", existing_ids)
    print("ML detections:", ml_detection_count)
    print("Total generated alerts:", len(generated))

    # STEP 9: SAVE NEW ALERTS

    new_alerts = 0
    skipped_alerts = 0

    for alert in generated:

        alert_id = alert["alert_id"]

        print("\nProcessing alert:", alert_id)
        print("Attack:", alert["attack_type"])

        if alert_id in existing_ids:

            print("SKIPPED: Duplicate alert")
            skipped_alerts += 1
            continue

        try:

            save_alert(alert)

            saved_alert = get_alert_by_id(alert_id)

            if saved_alert is not None:

                new_alerts += 1
                existing_ids.add(alert_id)

                print("SAVED SUCCESSFULLY")

            else:

                print("ERROR: Alert not found after saving")

        except Exception as error:

            print("DATABASE ERROR:", repr(error))
            raise

    # STEP 10: FINAL SUMMARY

    print("\n========== DETECTION SUMMARY ==========")

    print("Logs processed:", len(logs))
    print("Rule detections:", len(rule_results))
    print("ML detections:", ml_detection_count)
    print("Total generated:", len(generated))
    print("New alerts saved:", new_alerts)
    print("Duplicate alerts skipped:", skipped_alerts)

    print("=======================================\n")

    return {
        "logs_loaded": len(logs),
        "rule_detections": len(rule_results),
        "ml_detections": ml_detection_count,
        "generated_alerts": len(generated),
        "new_alerts": new_alerts
    }

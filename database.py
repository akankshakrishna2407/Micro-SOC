
import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).parent / "microsoc.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            attack_type TEXT,
            severity TEXT,
            confidence REAL,
            description TEXT,
            source_port INTEGER,
            destination_port INTEGER,
            protocol TEXT,
            raw_log TEXT,
            recommended_action TEXT,
            status TEXT
        )
    """)

    existing_columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
    }

    new_columns = {
        "investigation": "TEXT",
        "ai_severity": "TEXT",
        "ai_recommendation": "TEXT"
    }

    for column, data_type in new_columns.items():
        if column not in existing_columns:
            conn.execute(
                f"ALTER TABLE alerts ADD COLUMN {column} {data_type}"
            )

    conn.commit()
    conn.close()


def save_alert(alert):
    if hasattr(alert, "to_dict"):
        alert = alert.to_dict()

    conn = get_connection()

    conn.execute("""
        INSERT OR IGNORE INTO alerts (
            alert_id, timestamp, source_ip, destination_ip,
            attack_type, severity, confidence, description,
            source_port, destination_port, protocol,
            raw_log, recommended_action, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        alert["alert_id"],
        alert["timestamp"],
        alert["source_ip"],
        alert["destination_ip"],
        alert["attack_type"],
        alert["severity"],
        alert["confidence"],
        alert["description"],
        alert.get("source_port"),
        alert.get("destination_port"),
        alert.get("protocol"),
        json.dumps(alert.get("raw_log", {})),
        alert.get("recommended_action", "Investigate alert"),
        alert.get("status", "New")
    ))

    conn.commit()
    conn.close()


def get_all_alerts():
    conn = get_connection()
    cursor = conn.execute(
        "SELECT * FROM alerts ORDER BY timestamp DESC"
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()

    for row in rows:
        row["raw_log"] = json.loads(row["raw_log"] or "{}")

    return rows


def get_alert_by_id(alert_id):
    conn = get_connection()
    cursor = conn.execute(
        "SELECT * FROM alerts WHERE alert_id = ?",
        (alert_id,)
    )
    row = cursor.fetchone()
    conn.close()

    if row is None:
        return None

    alert = dict(row)
    alert["raw_log"] = json.loads(alert["raw_log"] or "{}")
    return alert


def get_alerts_by_severity(severity):
    conn = get_connection()
    cursor = conn.execute(
        "SELECT * FROM alerts WHERE severity = ? ORDER BY timestamp DESC",
        (severity,)
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()

    for row in rows:
        row["raw_log"] = json.loads(row["raw_log"] or "{}")

    return rows


def update_alert_ai_analysis(
    alert_id,
    investigation,
    ai_severity,
    ai_recommendation
):
    conn = get_connection()

    try:
        cursor = conn.execute("""
            UPDATE alerts
            SET investigation = ?,
                ai_severity = ?,
                ai_recommendation = ?
            WHERE alert_id = ?
        """, (
            investigation,
            ai_severity,
            ai_recommendation,
            alert_id
        ))

        conn.commit()
        return cursor.rowcount > 0

    finally:
        conn.close()


def update_alert_response(
    alert_id,
    recommended_action,
    status="Response Recommended"
):
    conn = get_connection()

    try:
        cursor = conn.execute("""
            UPDATE alerts
            SET recommended_action = ?, status = ?
            WHERE alert_id = ?
        """, (
            recommended_action,
            status,
            alert_id
        ))

        conn.commit()
        return cursor.rowcount > 0

    finally:
        conn.close()


def update_alert_status(alert_id, status):
    conn = get_connection()

    try:
        cursor = conn.execute("""
            UPDATE alerts
            SET status = ?
            WHERE alert_id = ?
        """, (status, alert_id))

        conn.commit()
        return cursor.rowcount > 0

    finally:
        conn.close()

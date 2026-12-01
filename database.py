
import sqlite3

DB_NAME = "microsoc.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


def initialize_database():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            timestamp TEXT,
            source_ip TEXT,
            event_type TEXT,
            description TEXT,
            evidence TEXT,
            risk_score INTEGER,
            severity TEXT,
            investigation TEXT,
            recommended_action TEXT,
            status TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS responses (
            response_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT,
            action TEXT,
            approved TEXT,
            execution_status TEXT,
            timestamp TEXT,
            FOREIGN KEY (incident_id)
            REFERENCES incidents(incident_id)
        )
    """)

    conn.commit()
    conn.close()


def save_incident(alert):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO incidents (
            incident_id,
            timestamp,
            source_ip,
            event_type,
            description,
            evidence,
            risk_score,
            severity,
            investigation,
            recommended_action,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        alert.get("incident_id", alert.get("event_id")),
        alert.get("timestamp"),
        alert.get("source_ip"),
        alert.get("event_type"),
        alert.get("description"),
        alert.get("evidence"),
        alert.get("risk_score"),
        alert.get("severity"),
        alert.get("investigation", ""),
        alert.get("recommended_action"),
        alert.get("status", "Pending")
    ))

    conn.commit()
    conn.close()


def get_all_incidents():
    conn = get_connection()

    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM incidents
        ORDER BY timestamp DESC
    """)

    rows = cursor.fetchall()
    conn.close()

    return [dict(row) for row in rows]


def get_incident(incident_id):
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM incidents
        WHERE incident_id = ?
    """, (incident_id,))

    row = cursor.fetchone()
    conn.close()

    return dict(row) if row else None


def update_incident_status(incident_id, status):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE incidents
        SET status = ?
        WHERE incident_id = ?
    """, (status, incident_id))

    conn.commit()
    conn.close()


def save_response(
    incident_id,
    action,
    approved,
    execution_status,
    timestamp
):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO responses (
            incident_id,
            action,
            approved,
            execution_status,
            timestamp
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        incident_id,
        action,
        approved,
        execution_status,
        timestamp
    ))

    conn.commit()
    conn.close()


def get_all_responses():
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM responses
        ORDER BY timestamp DESC
    """)

    rows = cursor.fetchall()
    conn.close()

    return [dict(row) for row in rows]




def update_incident_fields(
    incident_id,
    status,
    investigation=None,
    recommended_action=None
):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE incidents
        SET status = ?,
            investigation = COALESCE(?, investigation),
            recommended_action = COALESCE(?, recommended_action)
        WHERE incident_id = ?
    """, (
        status,
        investigation,
        recommended_action,
        incident_id
    ))

    conn.commit()
    conn.close()

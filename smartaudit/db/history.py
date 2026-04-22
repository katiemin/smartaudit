import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path.home() / ".smartaudit" / "history.db"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    timestamp TEXT,
    target_path TEXT,
    total_findings INTEGER,
    confirmed INTEGER,
    suppressed INTEGER,
    duration_seconds REAL,
    report_json TEXT
);
"""


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.execute(CREATE_TABLE)
    conn.commit()
    return conn


def save_scan(report: dict):
    """Persist a scan report to the local history database."""
    conn = get_connection()
    try:
        summary = report.get("summary", {})
        conn.execute(
            """INSERT OR REPLACE INTO scans
               (scan_id, timestamp, target_path, total_findings, confirmed, suppressed, duration_seconds, report_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                report["scan_id"],
                report["timestamp"],
                report["target"],
                summary.get("total_findings", 0),
                summary.get("confirmed", 0) + summary.get("llm_confirmed", 0),
                summary.get("suppressed_fp", 0),
                report.get("duration_seconds", 0.0),
                json.dumps(report),
            )
        )
        conn.commit()
    finally:
        conn.close()


def list_scans(limit: int = 20) -> list[dict]:
    """Return recent scan summaries."""
    conn = get_connection()
    try:
        cursor = conn.execute(
            """SELECT scan_id, timestamp, target_path, total_findings, confirmed, suppressed, duration_seconds
               FROM scans ORDER BY timestamp DESC LIMIT ?""",
            (limit,)
        )
        cols = [d[0] for d in cursor.description]
        return [dict(zip(cols, row)) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_scan(scan_id: str) -> dict | None:
    """Retrieve a full scan report by ID."""
    conn = get_connection()
    try:
        cursor = conn.execute(
            "SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)
        )
        row = cursor.fetchone()
        return json.loads(row[0]) if row else None
    finally:
        conn.close()

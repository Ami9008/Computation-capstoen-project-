
"""
SQLite database operations for scan history.
"""

import sqlite3
import json

from pathlib import Path

DATABASE_PATH = (
    Path(__file__).resolve().parent / "cloud_security.db"
)


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():

    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cloud_provider TEXT NOT NULL,
                environment TEXT NOT NULL,
                total_findings INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                severity_summary TEXT NOT NULL,
                findings TEXT NOT NULL,
                scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)


def save_scan(scan_result, risk_result):

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO scan_results (
                cloud_provider,
                environment,
                total_findings,
                risk_score,
                risk_level,
                severity_summary,
                findings
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_result["cloud_provider"],
            scan_result["environment"],
            scan_result["total_findings"],
            risk_result["risk_score"],
            risk_result["risk_level"],
            json.dumps(risk_result["severity_summary"]),
            json.dumps(scan_result["findings"])
        ))

        return cursor.lastrowid


def get_scan_history():

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM scan_results
            ORDER BY scan_time DESC
        """).fetchall()

        return [dict(row) for row in rows]


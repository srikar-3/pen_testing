import json
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "scans.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                summary TEXT NOT NULL,
                results TEXT NOT NULL
            )
        """)


def save_scan(target, scan_type, started_at, results):
    open_ports = sum(len(host.get("ports", [])) for host in results)
    hosts_up = sum(1 for host in results if host.get("status") == "up")
    summary = json.dumps({"hosts_up": hosts_up, "open_ports": open_ports})
    with get_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO scans (target, scan_type, started_at, summary, results) VALUES (?, ?, ?, ?, ?)",
            (target, scan_type, started_at, summary, json.dumps(results)),
        )
        return cursor.lastrowid


def get_scans(limit=50):
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict_row(row) for row in rows]


def get_scan(scan_id):
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict_row(row) if row else None


def delete_scan(scan_id):
    with get_connection() as connection:
        connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def dict_row(row):
    item = dict(row)
    item["summary"] = json.loads(item["summary"])
    item["results"] = json.loads(item["results"])
    return item

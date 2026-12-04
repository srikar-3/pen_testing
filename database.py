import json
import os
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "scans.db"
DATABASE_URL = os.environ.get("DATABASE_URL")


def get_connection():
    if DATABASE_URL:
        import psycopg
        from psycopg.rows import dict_row as psycopg_dict_row
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        return psycopg.connect(url, row_factory=psycopg_dict_row)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def placeholder():
    return "%s" if DATABASE_URL else "?"


def init_db():
    p = placeholder()
    with get_connection() as connection:
        if DATABASE_URL:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id BIGSERIAL PRIMARY KEY,
                    target TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    results TEXT NOT NULL
                )
            """)
        else:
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
    p = placeholder()
    with get_connection() as connection:
        if DATABASE_URL:
            row = connection.execute(
                f"INSERT INTO scans (target, scan_type, started_at, summary, results) VALUES ({p},{p},{p},{p},{p}) RETURNING id",
                (target, scan_type, started_at, summary, json.dumps(results)),
            ).fetchone()
            return row["id"]
        cursor = connection.execute(
            f"INSERT INTO scans (target, scan_type, started_at, summary, results) VALUES ({p},{p},{p},{p},{p})",
            (target, scan_type, started_at, summary, json.dumps(results)),
        )
        return cursor.lastrowid


def get_scans(limit=50):
    p = placeholder()
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT * FROM scans ORDER BY id DESC LIMIT {p}", (limit,)
        ).fetchall()
    return [dict_row(row) for row in rows]


def get_scan(scan_id):
    p = placeholder()
    with get_connection() as connection:
        row = connection.execute(f"SELECT * FROM scans WHERE id = {p}", (scan_id,)).fetchone()
    return dict_row(row) if row else None


def delete_scan(scan_id):
    p = placeholder()
    with get_connection() as connection:
        connection.execute(f"DELETE FROM scans WHERE id = {p}", (scan_id,))


def dict_row(row):
    item = dict(row)
    item["summary"] = json.loads(item["summary"])
    item["results"] = json.loads(item["results"])
    return item

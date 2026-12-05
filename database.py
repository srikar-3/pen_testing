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
            connection.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS assessments (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT,
                    username TEXT NOT NULL,
                    assessment_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    results TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS account_history (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT,
                    username TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT NOT NULL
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
            connection.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT NOT NULL,
                    assessment_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    results TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS account_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT NOT NULL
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


def create_user(username, password_hash, created_at):
    p = placeholder()
    with get_connection() as connection:
        if DATABASE_URL:
            row = connection.execute(
                f"INSERT INTO users (username, password_hash, created_at) VALUES ({p},{p},{p}) RETURNING id",
                (username, password_hash, created_at),
            ).fetchone()
            return row["id"]
        cursor = connection.execute(
            f"INSERT INTO users (username, password_hash, created_at) VALUES ({p},{p},{p})",
            (username, password_hash, created_at),
        )
        return cursor.lastrowid


def get_user(username):
    p = placeholder()
    with get_connection() as connection:
        row = connection.execute(
            f"SELECT * FROM users WHERE lower(username) = lower({p})",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def save_assessment(username, assessment_type, target, started_at, results, user_id=None):
    p = placeholder()
    summary = json.dumps({
        "finding_count": len(results.get("findings", [])) if isinstance(results, dict) else 0,
        "completed": True,
    })
    with get_connection() as connection:
        if DATABASE_URL:
            row = connection.execute(
                f"INSERT INTO assessments (user_id, username, assessment_type, target, started_at, summary, results) VALUES ({p},{p},{p},{p},{p},{p},{p}) RETURNING id",
                (user_id, username, assessment_type, target, started_at, summary, json.dumps(results)),
            ).fetchone()
            return row["id"]
        cursor = connection.execute(
            f"INSERT INTO assessments (user_id, username, assessment_type, target, started_at, summary, results) VALUES ({p},{p},{p},{p},{p},{p},{p})",
            (user_id, username, assessment_type, target, started_at, summary, json.dumps(results)),
        )
        return cursor.lastrowid


def get_assessment_history(limit=50, username=None):
    p = placeholder()
    with get_connection() as connection:
        if username:
            rows = connection.execute(
                f"SELECT * FROM assessments WHERE lower(username) = lower({p}) ORDER BY id DESC LIMIT {p}",
                (username, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                f"SELECT * FROM assessments ORDER BY id DESC LIMIT {p}", (limit,),
            ).fetchall()
    history = []
    for row in rows:
        item = dict(row)
        item["summary"] = json.loads(item["summary"])
        item["results"] = json.loads(item["results"])
        history.append(item)
    return history


def save_account_history(username, event_type, created_at, details=None, user_id=None):
    p = placeholder()
    with get_connection() as connection:
        if DATABASE_URL:
            connection.execute(
                f"INSERT INTO account_history (user_id, username, event_type, details, created_at) VALUES ({p},{p},{p},{p},{p})",
                (user_id, username, event_type, details, created_at),
            )
        else:
            connection.execute(
                f"INSERT INTO account_history (user_id, username, event_type, details, created_at) VALUES ({p},{p},{p},{p},{p})",
                (user_id, username, event_type, details, created_at),
            )


def get_account_history(limit=100, username=None):
    p = placeholder()
    with get_connection() as connection:
        if username:
            rows = connection.execute(
                f"SELECT * FROM account_history WHERE lower(username) = lower({p}) ORDER BY id DESC LIMIT {p}",
                (username, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                f"SELECT * FROM account_history ORDER BY id DESC LIMIT {p}", (limit,),
            ).fetchall()
    return [dict(row) for row in rows]

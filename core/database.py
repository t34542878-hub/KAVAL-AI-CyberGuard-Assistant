"""SQLite persistence layer for KAVAL AI."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import DB_PATH


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Return a SQLite connection with foreign keys enabled."""
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Create all required tables if they do not exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                score INTEGER NOT NULL,
                reasons TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                role TEXT NOT NULL,
                language TEXT NOT NULL,
                message TEXT NOT NULL,
                audio_used INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service_name TEXT NOT NULL,
                price REAL NOT NULL,
                currency TEXT NOT NULL DEFAULT 'INR',
                billing_cycle TEXT NOT NULL,
                trial_end_date TEXT,
                renewal_date TEXT NOT NULL,
                payment_method TEXT NOT NULL DEFAULT 'UPI',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS permission_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                app_name TEXT NOT NULL,
                permissions TEXT NOT NULL,
                overall_risk TEXT NOT NULL,
                notes TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def add_scan(
    scan_type: str,
    input_preview: str,
    risk_level: str,
    score: int,
    reasons: list[str],
    db_path: Path | None = None,
) -> int:
    """Insert a scan record and return its row ID."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_history
                (created_at, scan_type, input_preview, risk_level, score, reasons)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                _now_iso(),
                scan_type,
                input_preview[:200],
                risk_level,
                int(score),
                json.dumps(reasons, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


def get_scans(
    scan_type: str | None = None,
    risk_level: str | None = None,
    limit: int = 100,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch scan history records with optional filters."""
    query = "SELECT * FROM scan_history WHERE 1=1"
    params: list[Any] = []
    if scan_type and scan_type != "All":
        query += " AND scan_type = ?"
        params.append(scan_type.lower())
    if risk_level and risk_level != "All":
        query += " AND risk_level = ?"
        params.append(risk_level)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            try:
                item["reasons"] = json.loads(item["reasons"])
            except json.JSONDecodeError:
                item["reasons"] = []
            results.append(item)
        return results


def add_chat_message(
    role: str,
    language: str,
    message: str,
    audio_used: bool = False,
    db_path: Path | None = None,
) -> int:
    """Insert a chat message into chat_history."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO chat_history (created_at, role, language, message, audio_used)
            VALUES (?, ?, ?, ?, ?)
            """,
            (_now_iso(), role, language, message, 1 if audio_used else 0),
        )
        return int(cur.lastrowid)


def get_chat_history(limit: int = 50, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Return recent chat messages in chronological order."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM chat_history ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in reversed(rows)]


def add_subscription(
    service_name: str,
    price: float,
    currency: str,
    billing_cycle: str,
    trial_end_date: str | None,
    renewal_date: str,
    payment_method: str = "UPI",
    db_path: Path | None = None,
) -> int:
    """Insert a subscription reminder."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO subscriptions
                (service_name, price, currency, billing_cycle, trial_end_date,
                 renewal_date, payment_method, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                service_name.strip(),
                float(price),
                currency.strip(),
                billing_cycle,
                trial_end_date or None,
                renewal_date,
                payment_method,
                _now_iso(),
            ),
        )
        return int(cur.lastrowid)


def get_subscriptions(db_path: Path | None = None) -> list[dict[str, Any]]:
    """Return all saved subscriptions."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM subscriptions ORDER BY renewal_date ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def delete_subscription(sub_id: int, db_path: Path | None = None) -> None:
    """Delete a subscription by ID."""
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM subscriptions WHERE id = ?", (sub_id,))


def add_permission_check(
    app_name: str,
    permissions: list[str],
    overall_risk: str,
    notes: str,
    db_path: Path | None = None,
) -> int:
    """Insert an app permission check record."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO permission_checks
                (created_at, app_name, permissions, overall_risk, notes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                _now_iso(),
                app_name.strip(),
                json.dumps(permissions, ensure_ascii=False),
                overall_risk,
                notes,
            ),
        )
        return int(cur.lastrowid)


def get_setting(key: str, default: str = "", db_path: Path | None = None) -> str:
    """Read a setting value by key."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
        return str(row["value"]) if row else default


def set_setting(key: str, value: str, db_path: Path | None = None) -> None:
    """Upsert a setting key-value pair."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )


def clear_all_data(db_path: Path | None = None) -> None:
    """Delete all user data from every table."""
    with get_connection(db_path) as conn:
        for table in (
            "scan_history",
            "chat_history",
            "subscriptions",
            "permission_checks",
            "settings",
        ):
            conn.execute(f"DELETE FROM {table}")

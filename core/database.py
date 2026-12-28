"""SQLite database connection, schema setup, and parameterized CRUD helpers."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import DB_PATH, INPUT_PREVIEW_MAX_LEN


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_connection(db_path: Path | str = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled and row dict access."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path | str = DB_PATH) -> None:
    """Create all KAVAL AI tables if they do not already exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                scan_type TEXT NOT NULL CHECK(scan_type IN ('message', 'url', 'permission')),
                input_preview TEXT NOT NULL,
                risk_level TEXT NOT NULL CHECK(risk_level IN ('Low', 'Medium', 'High')),
                score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100),
                reasons TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                language TEXT NOT NULL,
                message TEXT NOT NULL,
                audio_used INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service_name TEXT NOT NULL,
                price REAL NOT NULL CHECK(price >= 0),
                currency TEXT NOT NULL DEFAULT 'INR',
                billing_cycle TEXT NOT NULL,
                trial_end_date TEXT,
                renewal_date TEXT,
                payment_method TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS permission_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                app_name TEXT NOT NULL,
                permissions TEXT NOT NULL,
                overall_risk TEXT NOT NULL CHECK(overall_risk IN ('Low', 'Medium', 'High')),
                notes TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )


def add_scan_history(
    scan_type: str,
    input_preview: str,
    risk_level: str,
    score: int,
    reasons: list[str],
    db_path: Path | str = DB_PATH,
) -> int:
    """Insert a scan record using a redacted preview and return its ID."""
    preview = (input_preview or "")[:INPUT_PREVIEW_MAX_LEN]
    clamped_score = max(0, min(100, int(score)))
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history
                (created_at, scan_type, input_preview, risk_level, score, reasons)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                _utc_now_iso(),
                scan_type,
                preview,
                risk_level,
                clamped_score,
                json.dumps(reasons, ensure_ascii=False),
            ),
        )
        return int(cursor.lastrowid)


def get_scan_history(
    scan_type: str | None = None,
    risk_level: str | None = None,
    limit: int = 100,
    db_path: Path | str = DB_PATH,
) -> list[dict[str, Any]]:
    """Query scan history with optional filters, newest first."""
    clauses: list[str] = []
    params: list[Any] = []
    if scan_type and scan_type != "All":
        clauses.append("scan_type = ?")
        params.append(scan_type.lower())
    if risk_level and risk_level != "All":
        clauses.append("risk_level = ?")
        params.append(risk_level)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, created_at, scan_type, input_preview, risk_level, score, reasons
            FROM scan_history
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            tuple(params),
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["reasons"] = json.loads(item["reasons"])
        except (json.JSONDecodeError, TypeError):
            item["reasons"] = []
        results.append(item)
    return results


def add_chat_message(
    role: str,
    language: str,
    message: str,
    audio_used: bool = False,
    db_path: Path | str = DB_PATH,
) -> int:
    """Save a chat message in chat_history."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO chat_history (created_at, role, language, message, audio_used)
            VALUES (?, ?, ?, ?, ?)
            """,
            (_utc_now_iso(), role, language, message, 1 if audio_used else 0),
        )
        return int(cursor.lastrowid)


def get_chat_history(
    limit: int = 50,
    db_path: Path | str = DB_PATH,
) -> list[dict[str, Any]]:
    """Return recent chat messages in chronological order."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, role, language, message, audio_used
            FROM (
                SELECT * FROM chat_history ORDER BY id DESC LIMIT ?
            )
            ORDER BY id ASC
            """,
            (int(limit),),
        ).fetchall()
    return [dict(row) for row in rows]


def add_subscription(
    service_name: str,
    price: float,
    currency: str,
    billing_cycle: str,
    trial_end_date: str | None = None,
    renewal_date: str | None = None,
    payment_method: str = "",
    notes: str = "",
    db_path: Path | str = DB_PATH,
) -> int:
    """Insert a subscription entry and return its ID."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO subscriptions
                (service_name, price, currency, billing_cycle,
                 trial_end_date, renewal_date, payment_method, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                service_name.strip(),
                float(price),
                currency.strip().upper(),
                billing_cycle.strip(),
                trial_end_date or None,
                renewal_date or None,
                payment_method.strip(),
                notes.strip(),
                _utc_now_iso(),
            ),
        )
        return int(cursor.lastrowid)


def get_subscriptions(db_path: Path | str = DB_PATH) -> list[dict[str, Any]]:
    """Return all saved subscriptions ordered by creation descending."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, service_name, price, currency, billing_cycle,
                   trial_end_date, renewal_date, payment_method, notes, created_at
            FROM subscriptions
            ORDER BY id DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def delete_subscription(sub_id: int, db_path: Path | str = DB_PATH) -> None:
    """Delete a subscription by ID."""
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM subscriptions WHERE id = ?", (int(sub_id),))


def add_permission_check(
    app_name: str,
    permissions: list[str],
    overall_risk: str,
    notes: str = "",
    db_path: Path | str = DB_PATH,
) -> int:
    """Store an app permission assessment."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO permission_checks
                (created_at, app_name, permissions, overall_risk, notes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                _utc_now_iso(),
                app_name.strip(),
                json.dumps(permissions, ensure_ascii=False),
                overall_risk,
                notes.strip(),
            ),
        )
        return int(cursor.lastrowid)


def get_permission_checks(
    limit: int = 50,
    db_path: Path | str = DB_PATH,
) -> list[dict[str, Any]]:
    """Return stored permission check records, newest first."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, app_name, permissions, overall_risk, notes
            FROM permission_checks
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["permissions"] = json.loads(item["permissions"])
        except (json.JSONDecodeError, TypeError):
            item["permissions"] = []
        results.append(item)
    return results


def get_setting(
    key: str,
    default: str = "",
    db_path: Path | str = DB_PATH,
) -> str:
    """Read a key from the settings table."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else default


def set_setting(key: str, value: str, db_path: Path | str = DB_PATH) -> None:
    """Upsert a setting value using parameterized SQL."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, str(value)),
        )


def clear_all_data(db_path: Path | str = DB_PATH) -> None:
    """Delete all user records from every table, including consent settings."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            DELETE FROM scan_history;
            DELETE FROM chat_history;
            DELETE FROM subscriptions;
            DELETE FROM permission_checks;
            DELETE FROM settings;
            """
        )

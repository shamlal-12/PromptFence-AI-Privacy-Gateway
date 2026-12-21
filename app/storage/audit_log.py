"""Metadata-only SQLite audit log. Never write raw prompt or placeholder maps here."""
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).resolve().parents[2] / "promptfence_audit.db"


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                role TEXT NOT NULL,
                decision TEXT NOT NULL,
                entity_count INTEGER NOT NULL,
                entity_types TEXT NOT NULL,
                provider_used INTEGER NOT NULL
            )
        """)
        # Migration: older databases do not have the leak counter.
        cols = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        if "leak_count" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN leak_count INTEGER NOT NULL DEFAULT 0")


def log_event(role, decision, detections, provider_used=False, leak_count=0):
    types = ",".join(sorted({x["type"] for x in detections}))
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO events(created_at, role, decision, entity_count, entity_types, provider_used, leak_count) "
            "VALUES(?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), role, decision,
             len(detections), types, int(provider_used), int(leak_count)),
        )


def get_events(limit=500):
    with sqlite3.connect(DB_PATH) as conn:
        return conn.execute(
            "SELECT created_at, role, decision, entity_count, entity_types, provider_used, leak_count "
            "FROM events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()

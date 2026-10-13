"""SQLite connection helper used by the Users service."""
import sqlite3
from flask import current_app, g


def get_db():
    """Return a request-scoped connection with foreign keys enabled."""
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_error=None):
    """Close the current request's connection."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Initialize all database tables required for Service 1."""
    from pathlib import Path
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    db = get_db()
    db.executescript(schema)
    db.commit()

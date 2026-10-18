"""SQLite connection and schema management helpers.

The functions in this module use Flask's application and request contexts to
provide one database connection per request.
"""
import sqlite3
from flask import current_app, g


def get_db():
    """Return a request-scoped SQLite connection with foreign keys enabled.

    :returns: The connection stored on Flask's request context.
    :rtype: sqlite3.Connection
    """
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_error=None):
    """Close the current request's connection.

    :param _error: Flask teardown error, if one occurred.
    :type _error: BaseException or None
    """
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create all database tables required by the implemented services.

    The schema is loaded from ``schema.sql`` in this package and executed on
    the current Flask application database connection.
    """
    from pathlib import Path
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    db = get_db()
    db.executescript(schema)
    db.commit()

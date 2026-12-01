"""Shared fixtures for the Users & Identity test suite.

Every test gets its own temporary SQLite database and audit outbox under
pytest's ``tmp_path``; audit events are captured in memory instead of being
sent to the audit service. ``instance/security.db`` is never opened.
"""
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from app.database.connection import get_db, init_db

PASSWORD = "CorrectHorse12"
# Fast hash for fixture users only; production still uses Werkzeug's default.
FAST_HASH = generate_password_hash(PASSWORD, method="pbkdf2:sha256:1000")
REAL_DB = (Path(__file__).resolve().parents[4] / "instance" / "security.db").resolve()
PREFIX = "/TonyAbiHaidar/users"


@pytest.fixture
def audit_events():
    """Audit events the app tried to deliver during the test."""
    return []


@pytest.fixture
def make_app(tmp_path, audit_events):
    """Factory building an identity app on a temporary database."""
    def build(**overrides):
        config = {
            "TESTING": True,
            "DATABASE": str(tmp_path / "users-test.db"),
            "AUDIT_OUTBOX": str(tmp_path / "audit-outbox.db"),
            "NOTIFICATION_OUTBOX": str(tmp_path / "notification-outbox.db"),
            "AUDIT_ENABLED": True,
            "AUDIT_SENDER": audit_events.append,
            "NOTIFICATIONS_ENABLED": False,
            "RATE_LIMIT_ENABLED": False,
            "FAULT_INJECTION_ENABLED": False,
            "MFA_ENFORCE_USER_DELETE": True,
        }
        config.update(overrides)
        application = create_app(config)
        assert Path(application.config["DATABASE"]).resolve() != REAL_DB
        with application.app_context():
            init_db()
        return application
    return build


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def add_user(app):
    """Insert a user directly (fixture data) and return its id."""
    def insert(username, role="Regular User", status="Active", email=None):
        with app.app_context():
            db = get_db()
            cursor = db.execute(
                """INSERT INTO users(full_name, username, email, password_hash, department, role, account_status)
                   VALUES(?,?,?,?,?,?,?)""",
                (username.title(), username, email or f"{username}@example.com", FAST_HASH, "IT", role, status))
            db.commit()
            return cursor.lastrowid
    return insert


@pytest.fixture
def login(client):
    """Log in through the API and return Authorization headers."""
    def do_login(identifier, password=PASSWORD):
        response = client.post(PREFIX + "/login", json={"identifier": identifier, "password": password})
        assert response.status_code == 200, response.get_json()
        return {"Authorization": "Bearer " + response.get_json()["access_token"]}
    return do_login


@pytest.fixture
def admin(add_user, login):
    """An active administrator: (id, auth headers)."""
    user_id = add_user("admin", role="Administrator")
    return user_id, login("admin")


@pytest.fixture
def regular(add_user, login):
    """An active regular user: (id, auth headers)."""
    user_id = add_user("regular")
    return user_id, login("regular")

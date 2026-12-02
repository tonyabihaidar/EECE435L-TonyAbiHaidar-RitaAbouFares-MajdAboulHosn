"""Shared fixtures for the Incident Management test suite.

Incidents normally call the identity service (tokens, reporters, analysts) and
the assets service (affected asset) over HTTP. A fake token resolver and a
fake ``ServiceClient`` replace those calls; each test has its own temporary
SQLite database, so ``instance/security.db`` is never touched.
"""
from pathlib import Path

import pytest

from app.database.connection import get_db, init_db
from app.services.incidents import create_app
import app.services.incidents.service as incident_service

REAL_DB = (Path(__file__).resolve().parents[4] / "instance" / "security.db").resolve()
IDENTITIES = {
    "admin": {"id": 1, "role": "Administrator", "account_status": "Active"},
    "analyst": {"id": 2, "role": "Security Analyst", "account_status": "Active"},
    "analyst2": {"id": 3, "role": "Security Analyst", "account_status": "Active"},
    "auditor": {"id": 4, "role": "Auditor", "account_status": "Active"},
    "regular": {"id": 5, "role": "Regular User", "account_status": "Active"},
    "regular2": {"id": 6, "role": "Regular User", "account_status": "Active"},
    "dormant": {"id": 7, "role": "Security Analyst", "account_status": "Inactive"},
}
USERS_BY_ID = {i["id"]: i for i in IDENTITIES.values()}
ASSET_IDS = {1, 2}


class FakeClient:
    """Stands in for ServiceClient (identity + assets lookups over HTTP)."""

    def __init__(self, *_args, **_kwargs):
        pass

    def user(self, user_id):
        return USERS_BY_ID.get(user_id)

    def user_exists(self, user_id):
        return user_id in USERS_BY_ID

    def asset(self, asset_id):
        return {"id": asset_id} if asset_id in ASSET_IDS else None


@pytest.fixture
def audit_events():
    return []


@pytest.fixture
def make_app(tmp_path, audit_events, monkeypatch):
    monkeypatch.setattr(incident_service, "ServiceClient", FakeClient)

    def build(**overrides):
        config = {
            "TESTING": True,
            "DATABASE": str(tmp_path / "incidents-test.db"),
            "AUDIT_OUTBOX": str(tmp_path / "audit-outbox.db"),
            "NOTIFICATION_OUTBOX": str(tmp_path / "notification-outbox.db"),
            "AUDIT_ENABLED": True,
            "AUDIT_SENDER": audit_events.append,
            "IDENTITY_RESOLVER": IDENTITIES.get,
            "NOTIFICATIONS_ENABLED": False,
            "FAULT_INJECTION_ENABLED": False,
        }
        config.update(overrides)
        application = create_app(config)
        assert Path(application.config["DATABASE"]).resolve() != REAL_DB
        with application.app_context():
            init_db()
            db = get_db()
            db.executemany(
                "INSERT OR IGNORE INTO users(id, full_name, username, email, password_hash, department, role, account_status)"
                " VALUES(?,?,?,?,?,?,?,?)",
                [(i["id"], name, name, f"{name}@example.com", "x", "IT", i["role"], i["account_status"])
                 for name, i in IDENTITIES.items()])
            db.executemany(
                "INSERT OR IGNORE INTO assets(id, name, asset_type, ip_address, department, owner_id, criticality)"
                " VALUES(?, ?, 'Server', '10.0.0.1', 'IT', 1, 'High')",
                [(asset_id, f"asset-{asset_id}") for asset_id in ASSET_IDS])
            db.commit()
        return application
    return build


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def incident_payload():
    def build(**changes):
        data = {"title": "Phishing email", "description": "User clicked a link",
                "category": "Phishing", "severity": "High", "asset_id": 1}
        data.update(changes)
        return {k: v for k, v in data.items() if v is not None}
    return build


@pytest.fixture
def create_incident(client, incident_payload):
    """Create an incident through the API as ``role`` and return its JSON."""
    def create(role="regular", **changes):
        response = client.post("/TonyAbiHaidar/incidents", headers={"Authorization": f"Bearer {role}"},
                               json=incident_payload(**changes))
        assert response.status_code == 201, response.get_json()
        return response.get_json()
    return create

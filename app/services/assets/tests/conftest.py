"""Shared fixtures for the Asset Management test suite.

The assets service normally validates bearer tokens and asset owners by
calling the identity service over HTTP. Here a fake token resolver
(``IDENTITY_RESOLVER``) and a fake owner lookup replace those calls, and each
test runs on its own temporary SQLite database.
"""
from pathlib import Path

import pytest

from app.database.connection import get_db, init_db
from app.services.assets import create_app
import app.services.assets.service as asset_service

REAL_DB = (Path(__file__).resolve().parents[4] / "instance" / "security.db").resolve()
PREFIX = "/TonyAbiHaidar/assets"
SERVICE_TOKEN = "test-service-token"
IDENTITIES = {
    "admin": {"id": 1, "role": "Administrator", "account_status": "Active"},
    "analyst": {"id": 2, "role": "Security Analyst", "account_status": "Active"},
    "auditor": {"id": 3, "role": "Auditor", "account_status": "Active"},
    "regular": {"id": 4, "role": "Regular User", "account_status": "Active"},
    "suspended": {"id": 5, "role": "Administrator", "account_status": "Suspended"},
}
EXISTING_OWNERS = {1, 2, 3, 4}


class FakeUsers:
    """Stands in for the identity service's user lookup."""

    def __init__(self, *_args, **_kwargs):
        pass

    def user_exists(self, user_id):
        return user_id in EXISTING_OWNERS


def headers(role):
    return {"Authorization": f"Bearer {role}"}


@pytest.fixture
def audit_events():
    return []


@pytest.fixture
def make_app(tmp_path, audit_events, monkeypatch):
    monkeypatch.setattr(asset_service, "ServiceClient", FakeUsers)

    def build(**overrides):
        config = {
            "TESTING": True,
            "DATABASE": str(tmp_path / "assets-test.db"),
            "AUDIT_OUTBOX": str(tmp_path / "audit-outbox.db"),
            "NOTIFICATION_OUTBOX": str(tmp_path / "notification-outbox.db"),
            "AUDIT_ENABLED": True,
            "AUDIT_SENDER": audit_events.append,
            "AUDIT_INGEST_TOKEN": SERVICE_TOKEN,
            "IDENTITY_RESOLVER": IDENTITIES.get,
            "NOTIFICATIONS_ENABLED": False,
            "FAULT_INJECTION_ENABLED": False,
            "ASSET_CACHE_ENABLED": True,
            "ASSET_CACHE_TTL": 60,
        }
        config.update(overrides)
        application = create_app(config)
        assert Path(application.config["DATABASE"]).resolve() != REAL_DB
        with application.app_context():
            init_db()
            db = get_db()
            db.executemany(
                "INSERT OR IGNORE INTO users(id, full_name, username, email, password_hash, department, role)"
                " VALUES(?,?,?,?,?,?,?)",
                [(i["id"], name, name, f"{name}@example.com", "x", "IT", i["role"])
                 for name, i in IDENTITIES.items()])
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
def asset_payload():
    def build(**changes):
        data = {"name": "web-01", "asset_type": "Server", "ip_address": "10.0.0.10",
                "operating_system": "Ubuntu 24.04", "department": "IT", "owner_id": 1,
                "location": "Rack 4", "criticality": "High"}
        data.update(changes)
        return {k: v for k, v in data.items() if v is not None}
    return build


@pytest.fixture
def create_asset(client, asset_payload):
    def create(**changes):
        response = client.post(PREFIX, headers=headers("admin"), json=asset_payload(**changes))
        assert response.status_code == 201, response.get_json()
        return response.get_json()
    return create

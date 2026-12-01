"""Verify authentication and caching after the Sprint II branches are combined."""
import secrets
from types import SimpleNamespace
from unittest.mock import patch

import pyotp
import pytest

from app import create_app
from app.services.assets import create_app as assets_factory
from app.services.users import mfa

USERS = "/TonyAbiHaidar/users"
ASSETS = "/TonyAbiHaidar/assets"


def headers(token):
    return {"Authorization": "Bearer " + token}


@pytest.fixture
def identity(tmp_path):
    def build(**overrides):
        config = {"TESTING": True, "DATABASE": str(tmp_path / "identity.db"),
                  "AUDIT_OUTBOX": str(tmp_path / "outbox.db"), "AUDIT_ENABLED": False,
                  "NOTIFICATIONS_ENABLED": False, "RATE_LIMIT_ENABLED": False,
                  "MFA_ENFORCE_USER_DELETE": True}
        config.update(overrides)
        app = create_app(config)
        runner = app.test_cli_runner()
        assert runner.invoke(args=["init-db"]).exit_code == 0
        password = secrets.token_urlsafe(24)
        result = runner.invoke(args=["create-admin", "--username", "team_admin",
            "--email", "team_admin@example.test", "--full-name", "Team Test Admin",
            "--password", password])
        assert result.exit_code == 0, result.output
        client = app.test_client()
        response = client.post(USERS + "/login", json={"identifier": "team_admin", "password": password})
        assert response.status_code == 200
        return app, client, password, response.get_json()["access_token"]
    return build


def test_mfa_login_and_delete_require_fresh_codes(identity, monkeypatch):
    _, client, password, initial_token = identity()
    clock = [1_800_000_000]
    monkeypatch.setattr(mfa, "time", SimpleNamespace(time=lambda: clock[0]))
    response = client.post(USERS + "/register", headers=headers(initial_token), json={
        "full_name": "Temporary User", "username": "temporary_user", "email": "temporary@example.test",
        "department": "Test", "role": "Regular User", "password": secrets.token_urlsafe(24)})
    assert response.status_code == 201
    target_id = response.get_json()["id"]
    enrollment = client.post(USERS + "/mfa/enroll", headers=headers(initial_token))
    assert enrollment.status_code == 201
    authenticator = pyotp.TOTP(enrollment.get_json()["secret"])
    enrollment_code = authenticator.at(clock[0])
    response = client.post(USERS + "/mfa/verify", headers=headers(initial_token),
                           json={"code": enrollment_code})
    assert response.status_code == 200 and response.get_json()["enabled"] is True
    challenge = client.post(USERS + "/login", json={"identifier": "team_admin", "password": password})
    assert challenge.status_code == 200
    body = challenge.get_json()
    assert body["mfa_required"] is True and "access_token" not in body
    login_data = {"mfa_token": body["mfa_token"], "code": enrollment_code}
    assert client.post(USERS + "/login/mfa", json=login_data).status_code == 401
    clock[0] += 30
    login_data["code"] = authenticator.at(clock[0])
    response = client.post(USERS + "/login/mfa", json=login_data)
    assert response.status_code == 200
    token = response.get_json()["access_token"]
    introspection = client.get("/RitaAbouFares/identity", headers=headers(token))
    assert introspection.status_code == 200
    assert introspection.get_json()["role"] == "Administrator"
    assert client.post(USERS + "/login/mfa", json=login_data).status_code == 401
    path = USERS + "/" + str(target_id)
    assert client.delete(path, headers=headers(token)).status_code == 401
    assert client.delete(path, headers={**headers(token), "X-MFA-Code": login_data["code"]}).status_code == 401
    clock[0] += 30
    response = client.delete(path, headers={**headers(token), "X-MFA-Code": authenticator.at(clock[0])})
    assert response.status_code == 200
    assert client.get(USERS + "/temporary_user", headers=headers(token)).status_code == 404


def test_login_rate_limit_counts_failures_per_client(identity):
    _, client, _, _ = identity(RATE_LIMIT_ENABLED=True, LOGIN_RATE_LIMIT="2/60")
    credentials = {"identifier": "missing_user", "password": secrets.token_urlsafe(24)}
    source = {"REMOTE_ADDR": "192.0.2.123"}
    for _ in range(2):
        assert client.post(USERS + "/login", json=credentials, environ_overrides=source).status_code == 401
    denied = client.post(USERS + "/login", json=credentials, environ_overrides=source)
    assert denied.status_code == 429 and int(denied.headers["Retry-After"]) > 0
    other = client.post(USERS + "/login", json=credentials,
                        environ_overrides={"REMOTE_ADDR": "192.0.2.124"})
    assert other.status_code == 401


def test_asset_cache_keeps_authorization_and_invalidates_after_writes(identity, tmp_path):
    identity_app, client, _, token = identity()

    def resolve(bearer):
        response = client.get("/RitaAbouFares/identity", headers=headers(bearer))
        return response.get_json() if response.status_code == 200 else None

    assets = assets_factory({"TESTING": True, "DATABASE": identity_app.config["DATABASE"],
        "AUDIT_OUTBOX": str(tmp_path / "asset-outbox.db"), "AUDIT_ENABLED": False,
        "NOTIFICATIONS_ENABLED": False, "IDENTITY_RESOLVER": resolve,
        "ASSET_CACHE_ENABLED": True, "ASSET_CACHE_TTL": 60})
    asset_client = assets.test_client()
    with patch("app.common.service_runtime.ServiceClient.user_exists", return_value=True):
        response = asset_client.post(ASSETS, headers=headers(token), json={
            "name": "Original Asset", "asset_type": "Server", "ip_address": "192.0.2.10",
            "department": "Test", "owner_id": 1, "criticality": "High"})
    assert response.status_code == 201
    path = ASSETS + "/" + str(response.get_json()["id"])
    assert asset_client.get(path, headers=headers(token)).headers["X-Cache"] == "MISS"
    assert asset_client.get(path, headers=headers(token)).headers["X-Cache"] == "HIT"
    response = asset_client.put(path, headers=headers(token), json={"name": "Updated Asset"})
    assert response.status_code == 200
    refreshed = asset_client.get(path, headers=headers(token))
    assert refreshed.headers["X-Cache"] == "MISS" and refreshed.get_json()["name"] == "Updated Asset"
    assert asset_client.get(path, headers=headers(token)).headers["X-Cache"] == "HIT"
    response = client.post(USERS + "/register", headers=headers(token), json={
        "full_name": "Regular User", "username": "regular_user", "email": "regular@example.test",
        "department": "Test", "role": "Regular User", "password": "test-only-password-123"})
    assert response.status_code == 201
    login = client.post(USERS + "/login", json={"identifier": "regular_user", "password": "test-only-password-123"})
    regular_token = login.get_json()["access_token"]
    assert asset_client.get(path, headers=headers(regular_token)).status_code == 403
    assert asset_client.get(ASSETS + "/cache/stats", headers=headers(regular_token)).status_code == 403
    stats = asset_client.get(ASSETS + "/cache/stats", headers=headers(token))
    assert stats.status_code == 200 and stats.get_json()["hits"] >= 2

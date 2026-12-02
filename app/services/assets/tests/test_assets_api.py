"""HTTP behaviour of the asset endpoints: roles, status codes and error bodies."""
import os

import pytest

from app.common.errors import ApiError

PREFIX = "/TonyAbiHaidar/assets"
SERVICE_TOKEN = "test-service-token"  # Matches AUDIT_INGEST_TOKEN in conftest.


def headers(role):
    return {"Authorization": f"Bearer {role}"}


def assert_error(response, status):
    assert response.status_code == status, response.get_json()
    body = response.get_json()
    assert body["status"] == "error" and body["message"]
    return body


def test_full_crud_as_administrator(client, asset_payload, audit_events):
    created = client.post(PREFIX, headers=headers("admin"), json=asset_payload())
    assert created.status_code == 201
    asset_id = created.get_json()["id"]
    assert client.put(f"{PREFIX}/{asset_id}", headers=headers("admin"), json={"name": "web-01b"}).get_json()["name"] == "web-01b"
    assert client.delete(f"{PREFIX}/{asset_id}", headers=headers("admin")).status_code == 200
    actions = [event["action"] for event in audit_events]
    assert actions == ["ASSET_CREATED", "ASSET_UPDATED", "ASSET_DELETED"]


@pytest.mark.parametrize("method, path, allowed", [
    ("post", "", {"admin"}),
    ("get", "", {"admin", "auditor"}),
    ("get", "/search?criticality=High", {"admin", "analyst", "auditor"}),
    ("get", "/{id}", {"admin", "analyst", "auditor"}),
    ("put", "/{id}", {"admin"}),
    ("delete", "/{id}", {"admin"}),
])
def test_role_matrix(client, create_asset, asset_payload, method, path, allowed):
    for role in ("admin", "analyst", "auditor", "regular"):
        asset = create_asset()
        body = asset_payload() if method == "post" else ({"name": "renamed"} if method == "put" else None)
        response = getattr(client, method)(PREFIX + path.format(id=asset["id"]), headers=headers(role), json=body)
        if role in allowed:
            assert response.status_code < 300, (role, response.get_json())
        else:
            assert_error(response, 403)


@pytest.mark.parametrize("auth", [None, "Basic xyz", "Bearer", "Bearer unknown-token", "Bearer suspended"])
def test_401_for_missing_invalid_or_inactive_identity(client, auth):
    request_headers = {"Authorization": auth} if auth else {}
    assert_error(client.get(PREFIX, headers=request_headers), 401)


def test_400_examples(client, asset_payload):
    assert_error(client.post(PREFIX, headers=headers("admin"), data="not json", content_type="application/json"), 400)
    assert_error(client.post(PREFIX, headers=headers("admin"), json=asset_payload(ip_address="300.0.0.1")), 400)
    assert_error(client.get(PREFIX + "/search?color=red", headers=headers("admin")), 400)


def test_404_examples(client):
    assert_error(client.get(PREFIX + "/424242", headers=headers("admin")), 404)
    assert_error(client.get(PREFIX + "/not-a-number", headers=headers("admin")), 404)


def test_internal_lookup_requires_service_token(client, create_asset):
    asset = create_asset()
    assert_error(client.get(f"{PREFIX}/internal/{asset['id']}"), 401)
    assert_error(client.get(f"{PREFIX}/internal/{asset['id']}", headers={"X-Service-Token": "wrong"}), 401)
    ok = client.get(f"{PREFIX}/internal/{asset['id']}", headers={"X-Service-Token": SERVICE_TOKEN})
    assert ok.status_code == 200 and ok.get_json()["id"] == asset["id"]


def test_internal_lookup_unconfigured_is_503(make_app):
    client = make_app(AUDIT_INGEST_TOKEN="").test_client()
    assert_error(client.get(f"{PREFIX}/internal/1", headers={"X-Service-Token": "x"}), 503)


def test_503_when_identity_service_is_down(make_app, monkeypatch):
    def unavailable(_token):
        raise ApiError(503, "identity dependency unavailable")
    client = make_app(IDENTITY_RESOLVER=unavailable).test_client()
    assert assert_error(client.get(PREFIX, headers=headers("admin")), 503)["message"] == "identity dependency unavailable"


def test_500_is_generic(make_app):
    client = make_app(FAULT_INJECTION_ENABLED=True).test_client()
    body = assert_error(client.get(PREFIX + "/diagnostics/fault", headers=headers("admin")), 500)
    assert body["message"] == "Internal server error" and "request_id" in body
    assert "security.db" not in client.get(PREFIX + "/diagnostics/fault", headers=headers("admin")).get_data(as_text=True)


def test_fault_route_absent_by_default(client):
    assert_error(client.get(PREFIX + "/diagnostics/fault", headers=headers("admin")), 404)


@pytest.mark.live
@pytest.mark.skipif(os.getenv("LIVE_SERVICES") != "1", reason="needs the assets and identity services running")
def test_live_assets_rejects_unknown_token():
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    with pytest.raises(HTTPError) as caught:
        urlopen(Request("http://127.0.0.1:5007" + PREFIX, headers={"Authorization": "Bearer nope"}), timeout=10)
    assert caught.value.code == 401

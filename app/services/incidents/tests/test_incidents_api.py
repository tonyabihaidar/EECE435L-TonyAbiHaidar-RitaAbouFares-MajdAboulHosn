"""HTTP behaviour of the incident endpoints: roles, status codes and error bodies."""
import os

import pytest

from app.common.errors import ApiError
import app.services.incidents.service as incident_service

PREFIX = "/TonyAbiHaidar/incidents"


def auth(role):
    return {"Authorization": f"Bearer {role}"}


def assert_error(response, status):
    assert response.status_code == status, response.get_json()
    body = response.get_json()
    assert body["status"] == "error" and body["message"]
    return body


def test_end_to_end_workflow_is_audited(client, create_incident, audit_events):
    incident = create_incident()
    assert client.put(f"{PREFIX}/{incident['id']}/assign", headers=auth("admin"), json={"analyst_id": 2}).status_code == 200
    assert client.put(f"{PREFIX}/{incident['id']}/status", headers=auth("analyst"),
                      json={"status": "Under Investigation"}).status_code == 200
    assert client.post(f"{PREFIX}/{incident['id']}/notes", headers=auth("analyst"),
                       json={"content": "Host isolated"}).status_code == 201
    detail = client.get(f"{PREFIX}/{incident['id']}", headers=auth("regular")).get_json()
    assert detail["status"] == "Under Investigation" and len(detail["investigation_notes"]) == 1
    actions = [e["action"] for e in audit_events]
    assert actions == ["INCIDENT_CREATED", "INCIDENT_ASSIGNED", "INCIDENT_STATUS_CHANGED", "INCIDENT_NOTE_ADDED"]


@pytest.mark.parametrize("method, path, allowed", [
    ("post", "", {"admin", "regular"}),
    ("get", "", {"admin", "auditor"}),
    ("put", "/{id}/assign", {"admin"}),
    ("put", "/{id}/status", {"admin", "analyst"}),
    ("post", "/{id}/notes", {"admin", "analyst"}),
])
def test_role_matrix(client, create_incident, incident_payload, method, path, allowed):
    bodies = {"": incident_payload(), "/{id}/assign": {"analyst_id": 2},
              "/{id}/status": {"status": "Under Investigation"}, "/{id}/notes": {"content": "x"}}
    for role in ("admin", "analyst", "auditor", "regular"):
        incident = create_incident()
        client.put(f"{PREFIX}/{incident['id']}/assign", headers=auth("admin"), json={"analyst_id": 2})
        response = getattr(client, method)(PREFIX + path.format(id=incident["id"]), headers=auth(role),
                                           json=bodies[path])
        if role in allowed:
            assert response.status_code < 300, (role, path, response.get_json())
        else:
            assert_error(response, 403)


@pytest.mark.parametrize("header", [None, "Token abc", "Bearer ", "Bearer forged"])
def test_401_without_valid_token(client, header):
    assert_error(client.get(PREFIX, headers={"Authorization": header} if header else {}), 401)


def test_400_404_examples(client, create_incident):
    assert_error(client.post(PREFIX, headers=auth("regular"), data="{", content_type="application/json"), 400)
    assert_error(client.post(PREFIX, headers=auth("regular"), json={"title": "x"}), 400)
    assert_error(client.get(f"{PREFIX}/999", headers=auth("admin")), 404)
    incident = create_incident()
    assert_error(client.put(f"{PREFIX}/{incident['id']}/status", headers=auth("admin"), json={"status": "Closed"}), 400)


def test_503_when_assets_service_is_down(client, incident_payload, monkeypatch):
    def unavailable(self, asset_id):
        raise ApiError(503, "assets dependency unavailable")
    monkeypatch.setattr(incident_service.ServiceClient, "asset", unavailable)
    body = assert_error(client.post(PREFIX, headers=auth("regular"), json=incident_payload()), 503)
    assert body["message"] == "assets dependency unavailable"


def test_503_when_identity_service_is_down(make_app):
    def unavailable(_token):
        raise ApiError(503, "identity dependency unavailable")
    client = make_app(IDENTITY_RESOLVER=unavailable).test_client()
    assert_error(client.get(PREFIX, headers=auth("admin")), 503)


def test_500_is_generic(make_app):
    client = make_app(FAULT_INJECTION_ENABLED=True).test_client()
    body = assert_error(client.get(PREFIX + "/diagnostics/fault", headers=auth("admin")), 500)
    assert body["message"] == "Internal server error"
    assert "Simulated" not in client.get(PREFIX + "/diagnostics/fault", headers=auth("admin")).get_data(as_text=True)


def test_fault_route_absent_by_default(client):
    assert_error(client.get(PREFIX + "/diagnostics/fault", headers=auth("admin")), 404)


@pytest.mark.live
@pytest.mark.skipif(os.getenv("LIVE_SERVICES") != "1", reason="needs the incidents and identity services running")
def test_live_incidents_rejects_unknown_token():
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    with pytest.raises(HTTPError) as caught:
        urlopen(Request("http://127.0.0.1:5008" + PREFIX, headers={"Authorization": "Bearer nope"}), timeout=10)
    assert caught.value.code == 401

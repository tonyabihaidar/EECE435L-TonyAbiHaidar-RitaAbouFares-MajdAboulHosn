"""HTTP behaviour of the Users & Identity endpoints, including status codes."""
import os

import pytest

PREFIX = "/TonyAbiHaidar/users"


def assert_error(response, status):
    assert response.status_code == status
    body = response.get_json()
    assert body["status"] == "error" and isinstance(body["message"], str) and body["message"]
    return body


def test_register_and_login_round_trip(client):
    created = client.post(PREFIX + "/register", json={
        "full_name": "New Person", "username": "newbie", "email": "newbie@example.com",
        "password": "averylongpass", "department": "IT"})
    assert created.status_code == 201
    login = client.post(PREFIX + "/login", json={"identifier": "newbie", "password": "averylongpass"})
    assert login.status_code == 200 and login.get_json()["user"]["id"] == created.get_json()["id"]


def test_400_for_malformed_json_and_missing_fields(client):
    assert_error(client.post(PREFIX + "/register", data="{not json", content_type="application/json"), 400)
    assert_error(client.post(PREFIX + "/register", json={"username": "x"}), 400)


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer"},
                                     {"Authorization": "Bearer not-a-real-token"}])
def test_401_without_valid_bearer_token(client, headers):
    assert_error(client.get(PREFIX, headers=headers), 401)


def test_403_for_insufficient_role(client, regular):
    assert_error(client.get(PREFIX, headers=regular[1]), 403)
    assert_error(client.delete(PREFIX + "/1", headers=regular[1]), 403)


def test_404_for_missing_user_and_unknown_endpoint(client, admin):
    assert_error(client.get(PREFIX + "/nobody", headers=admin[1]), 404)
    assert_error(client.get("/TonyAbiHaidar/nothing-here"), 404)


def test_405_has_the_same_json_shape(client):
    assert_error(client.put(PREFIX + "/login"), 405)


def test_admin_and_auditor_can_list_users(client, admin, add_user, login):
    add_user("auditor", role="Auditor")
    assert client.get(PREFIX, headers=admin[1]).status_code == 200
    assert client.get(PREFIX, headers=login("auditor")).status_code == 200


def test_session_is_rejected_after_account_suspension(client, admin, add_user, login):
    user_id = add_user("temp")
    headers = login("temp")
    assert client.get(PREFIX + "/temp", headers=headers).status_code == 200
    client.put(f"{PREFIX}/{user_id}", headers=admin[1], json={"account_status": "Suspended"})
    assert_error(client.get(PREFIX + "/temp", headers=headers), 401)


def test_500_is_generic_and_does_not_leak_details(make_app, add_user, login):
    application = make_app(FAULT_INJECTION_ENABLED=True)
    client = application.test_client()
    add_user("boss", role="Administrator")
    response = client.post(PREFIX + "/login", json={"identifier": "boss", "password": "CorrectHorse12"})
    headers = {"Authorization": "Bearer " + response.get_json()["access_token"]}
    body = assert_error(client.get(PREFIX + "/diagnostics/fault", headers=headers), 500)
    assert body["message"] == "Internal server error" and len(body["request_id"]) == 32
    text = client.get(PREFIX + "/diagnostics/fault", headers=headers).get_data(as_text=True)
    assert "security.db" not in text and "RuntimeError" not in text and "Traceback" not in text


def test_fault_route_does_not_exist_by_default(client, admin):
    assert_error(client.get(PREFIX + "/diagnostics/fault", headers=admin[1]), 404)


def test_fault_route_is_admin_only(make_app, add_user, login):
    client = make_app(FAULT_INJECTION_ENABLED=True).test_client()
    add_user("plain")
    response = client.post(PREFIX + "/login", json={"identifier": "plain", "password": "CorrectHorse12"})
    headers = {"Authorization": "Bearer " + response.get_json()["access_token"]}
    assert_error(client.get(PREFIX + "/diagnostics/fault", headers=headers), 403)


def test_503_when_the_database_is_not_initialized(make_app, tmp_path):
    from app import create_app
    application = create_app({"TESTING": True, "DATABASE": str(tmp_path / "never-initialized.db"),
                              "AUDIT_ENABLED": False, "RATE_LIMIT_ENABLED": False})
    body = assert_error(application.test_client().post(PREFIX + "/login", json={"identifier": "a", "password": "b"}), 503)
    assert "no such table" not in body["message"]


@pytest.mark.live
@pytest.mark.skipif(os.getenv("LIVE_SERVICES") != "1", reason="needs the identity service running on port 5000")
def test_live_identity_rejects_missing_token():
    from urllib.error import HTTPError
    from urllib.request import urlopen
    with pytest.raises(HTTPError) as caught:
        urlopen("http://127.0.0.1:5000" + PREFIX, timeout=5)
    assert caught.value.code == 401

"""Threat tests with real temporary SQLite persistence.

Identity resolution and audit transport are injected at their HTTP boundaries;
these tests do not claim a live identity/audit service integration.
"""
import sqlite3

import pytest

from app.database.connection import get_db
from app.services.threats import create_app


BASE = "/RitaAbouFares/threats"
IDENTITIES = {
    "admin": {"id": 1, "role": "Administrator"},
    "analyst": {"id": 2, "role": "Security Analyst"},
    "auditor": {"id": 3, "role": "Auditor"},
    "regular": {"id": 4, "role": "Regular User"},
}


@pytest.fixture
def app(tmp_path):
    result = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "threats.db"),
        "IDENTITY_RESOLVER": lambda token: IDENTITIES.get(token),
        "AUDIT_ENABLED": False,
    })
    initialized = result.test_cli_runner().invoke(args=["init-db"])
    assert initialized.exit_code == 0, initialized.output
    return result


@pytest.fixture
def client(app):
    return app.test_client()


def headers(role="admin"):
    return {"Authorization": f"Bearer {role}"}


def payload(**changes):
    data = {
        "threat_type": "Domain", "threat_value": "risk.example",
        "description": "Indicator entered during a local test",
        "severity": "High", "source": "Local test",
    }
    data.update(changes)
    return data


def create(client, **changes):
    response = client.post(BASE, json=payload(**changes), headers=headers())
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def test_create_persist_retrieve_and_delete(client, app):
    created = create(client)
    assert created["id"] > 0
    assert created["date_added"].endswith(("Z", "+00:00"))
    with app.app_context():
        stored = get_db().execute("SELECT * FROM threats WHERE id=?", (created["id"],)).fetchone()
        assert stored["threat_value"] == created["threat_value"]
    assert client.get(f"{BASE}/{created['id']}", headers=headers("auditor")).get_json() == created
    assert client.delete(f"{BASE}/{created['id']}", headers=headers()).status_code == 200
    assert client.get(f"{BASE}/{created['id']}", headers=headers()).status_code == 404


@pytest.mark.parametrize("kind,value,canonical", [
    ("Domain", "Example.COM.", "example.com"),
    ("Domain", "xn--bcher-kva.example", "xn--bcher-kva.example"),
    ("IP Address", "2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
    ("IP Address", "192.0.2.10", "192.0.2.10"),
    ("File Hash", "A" * 32, "a" * 32),
    ("File Hash", "B" * 40, "b" * 40),
    ("File Hash", "C" * 64, "c" * 64),
    ("Malware Signature", "  CaseSensitive_SIG  ", "CaseSensitive_SIG"),
    ("Other Indicators", "  Custom Indicator  ", "Custom Indicator"),
])
def test_supported_indicator_formats(client, kind, value, canonical):
    assert create(client, threat_type=kind, threat_value=value)["threat_value"] == canonical


@pytest.mark.parametrize("kind,value", [
    ("IP Address", "999.2.3.4"), ("IP Address", "fe80::1%eth0"),
    ("IP Address", "192.168.001.1"), ("Domain", "https://example.com"),
    ("Domain", "localhost"), ("Domain", "bücher.example"),
    ("Domain", "name..example"), ("Domain", "name.example.."),
    ("Domain", "-name.example"), ("Domain", "name_.example"),
    ("Domain", "192.0.2.1"), ("Domain", "x" * 64 + ".example"),
    ("File Hash", "g" * 32), ("File Hash", "a" * 128),
    ("File Hash", "SHA256:" + "a" * 64),
])
def test_invalid_indicator_formats(client, kind, value):
    response = client.post(BASE, json=payload(threat_type=kind, threat_value=value), headers=headers())
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


@pytest.mark.parametrize("changes", [
    {"severity": "Urgent"}, {"severity": []}, {"threat_type": "URL"},
    {"threat_type": {}}, {"source": " "}, {"description": None},
    {"threat_value": 42}, {"id": 5}, {"description": "x" * 4097},
])
def test_invalid_fields_return_400(client, changes):
    assert client.post(BASE, json=payload(**changes), headers=headers()).status_code == 400


def test_missing_fields_and_non_object_json(client):
    data = payload()
    del data["source"]
    assert client.post(BASE, json=data, headers=headers()).status_code == 400
    assert client.post(BASE, json=[], headers=headers()).status_code == 400
    assert client.post(BASE, data="{broken", content_type="application/json", headers=headers()).status_code == 400


@pytest.mark.parametrize("kind,first,second", [
    ("Domain", "Example.COM.", "example.com"),
    ("IP Address", "2001:0db8::1", "2001:db8::1"),
    ("File Hash", "A" * 64, "a" * 64),
])
def test_equivalent_indicators_conflict(client, kind, first, second):
    create(client, threat_type=kind, threat_value=first)
    response = client.post(BASE, json=payload(threat_type=kind, threat_value=second), headers=headers())
    assert response.status_code == 409


def test_database_enforces_unique_pair_and_type_separation(client, app):
    original = create(client)
    create(client, threat_type="Other Indicators", threat_value=original["threat_value"])
    with app.app_context():
        with pytest.raises(sqlite3.IntegrityError):
            get_db().execute(
                "INSERT INTO threats(threat_type,threat_value,description,severity,source,date_added) VALUES(?,?,?,?,?,?)",
                ("Domain", original["threat_value"], "Duplicate", "High", "Test", original["date_added"]),
            )
        get_db().rollback()


def test_other_indicators_preserve_case_for_uniqueness(client):
    create(client, threat_type="Other Indicators", threat_value="CaseSensitive")
    create(client, threat_type="Other Indicators", threat_value="casesensitive")


def test_only_mutable_fields_change(client):
    created = create(client)
    url = f"{BASE}/{created['id']}"
    response = client.put(url, json={"description": "Reassessed", "severity": "Critical", "source": "Updated"}, headers=headers())
    assert response.status_code == 200
    updated = response.get_json()
    assert updated["severity"] == "Critical"
    for field in ("id", "threat_type", "threat_value", "date_added"):
        assert updated[field] == created[field]
    for changes in ({}, {"threat_value": "other.example"}, {"severity": "Urgent"}, {"date_added": "2030-01-01"}):
        assert client.put(url, json=changes, headers=headers()).status_code == 400


def test_search_combines_filters_and_escapes_wildcards(client):
    matching = create(client, threat_value="match.example", severity="Critical", source="CERT Team")
    create(client, threat_value="other.example", severity="Low", source="CERT Team")
    create(client, threat_type="Other Indicators", threat_value="literal%value", severity="Critical", source="CERT Team")
    response = client.get(BASE + "/search", query_string={
        "threat_type": "Domain", "threat_value": "MATCH", "severity": "Critical", "source": "cert",
    }, headers=headers("analyst"))
    assert response.status_code == 200
    assert [row["id"] for row in response.get_json()["items"]] == [matching["id"]]
    literal = client.get(BASE + "/search?threat_value=%25", headers=headers()).get_json()
    assert len(literal["items"]) == 1
    assert literal["items"][0]["threat_value"] == "literal%value"


def test_pagination_and_empty_results(client):
    for number in range(3):
        create(client, threat_value=f"indicator{number}.example")
    first = client.get(BASE + "?page=1&page_size=2", headers=headers()).get_json()
    assert len(first["items"]) == 2
    assert first["pagination"]["total"] == 3
    assert first["pagination"]["pages"] == 2
    assert first["next"]
    second = client.get(first["next"], headers=headers()).get_json()
    assert len(second["items"]) == 1
    assert not ({row["id"] for row in first["items"]} & {row["id"] for row in second["items"]})
    empty = client.get(BASE + "/search?source=absent", headers=headers()).get_json()
    assert empty["items"] == []
    assert empty["pagination"]["total"] == 0


@pytest.mark.parametrize("query", ["unknown=x", "severity=Urgent", "severity=High&severity=Low", "page=0", "page_size=0", "threat_value="])
def test_invalid_search_queries(client, query):
    assert client.get(BASE + "/search?" + query, headers=headers()).status_code == 400


@pytest.mark.parametrize("role,list_status,get_status,search_status,write_status", [
    ("admin", 200, 200, 200, 201),
    ("analyst", 200, 200, 200, 403),
    ("auditor", 200, 200, 403, 403),
    ("regular", 403, 403, 403, 403),
])
def test_service_permission_matrix(client, role, list_status, get_status, search_status, write_status):
    created = create(client)
    assert client.get(BASE, headers=headers(role)).status_code == list_status
    assert client.get(f"{BASE}/{created['id']}", headers=headers(role)).status_code == get_status
    assert client.get(BASE + "/search", headers=headers(role)).status_code == search_status
    assert client.post(BASE, json=payload(threat_value="second.example"), headers=headers(role)).status_code == write_status
    if role != "admin":
        url = f"{BASE}/{created['id']}"
        assert client.put(url, json={"severity": "Low"}, headers=headers(role)).status_code == 403
        assert client.delete(url, headers=headers(role)).status_code == 403


def test_missing_invalid_authentication_and_missing_ids(client):
    assert client.get(BASE).status_code == 401
    assert client.get(BASE, headers={"Authorization": "Basic admin"}).status_code == 401
    assert client.get(BASE, headers=headers("invalid")).status_code == 401
    for method in ("get", "put", "delete"):
        response = getattr(client, method)(BASE + "/999999", headers=headers())
        assert response.status_code == 404
    assert client.get(BASE + "/0", headers=headers()).status_code == 400
    assert client.get(BASE + "/not-an-id", headers=headers()).status_code == 404


def test_additive_initialization_preserves_records(client, app):
    created = create(client)
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0
    assert client.get(f"{BASE}/{created['id']}", headers=headers()).status_code == 200


def test_successful_changes_emit_audit_events(client, app, tmp_path):
    events = []
    app.config.update(AUDIT_ENABLED=True, AUDIT_OUTBOX=str(tmp_path / "outbox.db"), AUDIT_SENDER=events.append)
    created = create(client)
    url = f"{BASE}/{created['id']}"
    assert client.put(url, json={"severity": "Critical"}, headers=headers()).status_code == 200
    assert client.delete(url, headers=headers()).status_code == 200
    assert [event["action"] for event in events] == ["THREAT_CREATED", "THREAT_UPDATED", "THREAT_DELETED"]
    assert all(event["user_id"] == 1 and event["related_service"] == "threats" for event in events)
    assert all("password" not in event and "access_token" not in event for event in events)

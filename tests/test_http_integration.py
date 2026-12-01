"""Real HTTP between six apps and isolated SQLite; all records are test data."""
from collections import Counter
from contextlib import closing
import json
import secrets
import sqlite3
import time
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import pytest
from werkzeug.serving import make_server
from flask import Flask, jsonify

from app import create_app as identity_factory
from app.services.assets import create_app as assets_factory
from app.services.audit_logs import create_app as audit_factory
from app.services.incidents import create_app as incidents_factory
from app.services.threats import create_app as threats_factory
from app.services.reports import create_app as reports_factory


def call(base, path, token=None, body=None, method="GET", headers=None):
    outgoing = {"Accept": "application/json", **(headers or {})}
    if token:
        outgoing["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        outgoing["Content-Type"] = "application/json"
    req = Request(base + path, data=data, headers=outgoing, method=method)
    try:
        with urlopen(req, timeout=10) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


@pytest.fixture(scope="module")
def system(tmp_path_factory, request):
    folder = tmp_path_factory.mktemp("rita-http")
    secret = secrets.token_urlsafe(32)
    common = {"TESTING": True, "AUDIT_ENABLED": True, "AUDIT_INGEST_TOKEN": secret, "HTTP_TIMEOUT": 1}
    shared_database = getattr(request, "param", None) == "shared"
    def settings(name):
        # Assets and incidents share the identity database (their foreign keys reference users).
        database_name = "shared" if shared_database and name != "reports" else ("identity" if name in {"assets", "incidents"} else name)
        return {**common, "DATABASE": str(folder / f"{database_name}.db"),
                "AUDIT_OUTBOX": str(folder / f"{name}-outbox.db")}
    audit = audit_factory(settings("audit"))
    audit_server = make_server("127.0.0.1", 0, audit, threaded=True)
    audit_url = f"http://127.0.0.1:{audit_server.server_port}"
    # Bulk audit scenarios create many users; security controls have dedicated tests.
    identity = identity_factory({**settings("identity"), "AUDIT_URL": audit_url + "/RitaAbouFares/internal/logs",
                                 "RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_USER_DELETE": False})
    identity_server = make_server("127.0.0.1", 0, identity, threaded=True)
    identity_url = f"http://127.0.0.1:{identity_server.server_port}"
    for app in (identity, audit):
        app.config.update(IDENTITY_URL=identity_url + "/RitaAbouFares/identity", AUDIT_URL=audit_url + "/RitaAbouFares/internal/logs")
    assets = assets_factory({**settings("assets"), "IDENTITY_URL": identity.config["IDENTITY_URL"], "AUDIT_URL": identity.config["AUDIT_URL"]})
    assets_server = make_server("127.0.0.1", 0, assets, threaded=True)
    assets_url = f"http://127.0.0.1:{assets_server.server_port}"
    incidents = incidents_factory({**settings("incidents"), "IDENTITY_URL": identity.config["IDENTITY_URL"], "AUDIT_URL": identity.config["AUDIT_URL"],
        "SERVICE_URLS": {"assets": assets_url + "/TonyAbiHaidar/assets"}})
    incidents_server = make_server("127.0.0.1", 0, incidents, threaded=True)
    incidents_url = f"http://127.0.0.1:{incidents_server.server_port}"
    threats = threats_factory({**settings("threats"), "IDENTITY_URL": identity.config["IDENTITY_URL"], "AUDIT_URL": identity.config["AUDIT_URL"]})
    threats_server = make_server("127.0.0.1", 0, threats, threaded=True)
    threats_url = f"http://127.0.0.1:{threats_server.server_port}"
    reports = reports_factory({**settings("reports"), "IDENTITY_URL": identity.config["IDENTITY_URL"], "AUDIT_URL": identity.config["AUDIT_URL"],
        "SERVICE_URLS": {"users": identity_url + "/TonyAbiHaidar/users", "assets": assets_url + "/TonyAbiHaidar/assets",
                         "threats": threats_url + "/RitaAbouFares/threats?page_size=1",
                         "logs": audit_url + "/RitaAbouFares/logs?page_size=1",
                         "incidents": incidents_url + "/TonyAbiHaidar/incidents", "vulnerabilities": ""}})
    reports_server = make_server("127.0.0.1", 0, reports, threaded=True)
    servers = (identity_server, audit_server, threats_server, reports_server, assets_server, incidents_server)
    threads = [Thread(target=server.serve_forever, daemon=True) for server in servers]
    for app in (identity, audit, threats, assets, incidents):
        result = app.test_cli_runner().invoke(args=["init-db"])
        assert result.exit_code == 0, result.output
    for thread in threads:
        thread.start()
    try:
        password = secrets.token_urlsafe(24)
        result = identity.test_cli_runner().invoke(args=["create-admin", "--username", "http_admin", "--email", "http_admin@example.test",
            "--full-name", "HTTP Test Administrator", "--password", password])
        assert result.exit_code == 0, result.output
        status, login = call(identity_url, "/TonyAbiHaidar/users/login", body={"identifier": "http_admin", "password": password}, method="POST")
        assert status == 200
        tokens = {"Administrator": login["access_token"]}
        ids = {"Administrator": login["user"]["id"]}
        for role, name in (("Auditor", "auditor"), ("Security Analyst", "analyst"), ("Regular User", "regular")):
            status, user = call(identity_url, "/TonyAbiHaidar/users/register", tokens["Administrator"],
                {"full_name": "HTTP Test " + name, "username": "http_" + name, "email": name + "@example.test",
                 "department": "Test", "role": role, "password": password}, "POST")
            assert status == 201
            ids[role] = user["id"]
            status, login = call(identity_url, "/TonyAbiHaidar/users/login", body={"identifier": user["username"], "password": password}, method="POST")
            assert status == 200
            tokens[role] = login["access_token"]
        yield {"identity": identity_url, "assets": assets_url, "incidents": incidents_url, "threats": threats_url, "audit": audit_url,
               "reports": f"http://127.0.0.1:{reports_server.server_port}", "tokens": tokens,
               "ids": ids, "folder": folder, "secret": secret, "apps": (identity, audit, threats, reports, assets, incidents)}
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)


def indicator():
    return {"threat_type": "Domain", "threat_value": "http-" + uuid4().hex + ".example",
            "description": "Created by the real HTTP integration test", "severity": "Critical", "source": "Local integration test"}


def test_threat_http_crud_and_real_role_checks(system):
    base, admin = system["threats"], system["tokens"]["Administrator"]
    payload = indicator()
    status, record = call(base, "/RitaAbouFares/threats", admin, payload, "POST")
    assert status == 201
    path = "/RitaAbouFares/threats/" + str(record["id"])
    assert call(base, path, system["tokens"]["Auditor"])[0] == 200
    assert call(base, "/RitaAbouFares/threats/search?severity=Critical", system["tokens"]["Security Analyst"])[0] == 200
    assert call(base, "/RitaAbouFares/threats/search", system["tokens"]["Auditor"])[0] == 403
    assert call(base, "/RitaAbouFares/threats", system["tokens"]["Regular User"])[0] == 403
    assert call(base, "/RitaAbouFares/threats")[0] == 401
    assert call(base, "/RitaAbouFares/threats", "invalid-token")[0] == 401
    assert call(base, "/RitaAbouFares/threats", admin, {**payload, "threat_value": payload["threat_value"].upper() + "."}, "POST")[0] == 409
    assert call(base, "/RitaAbouFares/threats", admin, {**payload, "severity": []}, "POST")[0] == 400
    assert call(base, path, admin, {"description": "Updated through HTTP", "severity": "High"}, "PUT")[0] == 200
    assert call(base, path, system["tokens"]["Security Analyst"], method="DELETE")[0] == 403
    assert call(base, path, admin, method="DELETE")[0] == 200
    assert call(base, path, admin)[0] == 404


def test_real_reports_match_stored_records_and_follow_pages(system):
    admin = system["tokens"]["Administrator"]
    for _ in range(3):
        assert call(system["threats"], "/RitaAbouFares/threats", admin, indicator(), "POST")[0] == 201
    asset = {"name": "HTTP Critical Server", "asset_type": "Server", "ip_address": "192.0.2.17", "department": "Test",
             "owner_id": system["ids"]["Administrator"], "criticality": "Critical"}
    assert call(system["assets"], "/TonyAbiHaidar/assets", admin, asset, "POST")[0] == 201
    status, threat_report = call(system["reports"], "/RitaAbouFares/reports/threats", system["tokens"]["Auditor"])
    assert status == 200
    with closing(sqlite3.connect(system["folder"] / "threats.db")) as db:
        assert threat_report["total_threats"] == db.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
        assert threat_report["threats_by_severity"]["Critical"] == db.execute("SELECT COUNT(*) FROM threats WHERE severity='Critical'").fetchone()[0]
    status, asset_report = call(system["reports"], "/RitaAbouFares/reports/assets", admin)
    assert status == 200 and asset_report["total_assets"] == 1 and asset_report["critical_assets"] == 1
    status, activity = call(system["reports"], "/RitaAbouFares/reports/activity", admin)
    assert status == 200
    with closing(sqlite3.connect(system["folder"] / "audit.db")) as db:
        actions = Counter(row[0] for row in db.execute("SELECT action FROM logs"))
    assert activity["total_activities"] == sum(actions.values())
    assert activity["login_attempts"] == actions["LOGIN_SUCCESS"] + actions["LOGIN_FAILURE"]
    assert activity["failed_login_attempts"] == actions["LOGIN_FAILURE"]
    assert activity["most_performed_actions"] == [{"action": action, "count": count} for action, count in sorted(actions.items(), key=lambda x: (-x[1], x[0]))]
    for name in ("summary", "incidents"):
        status, report = call(system["reports"], "/RitaAbouFares/reports/" + name, system["tokens"]["Auditor"])
        assert status == 200
        with closing(sqlite3.connect(system["folder"] / "identity.db")) as db:
            assert report["total_incidents"] == db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    for name in ("vulnerabilities",):
        status, error = call(system["reports"], "/RitaAbouFares/reports/" + name, admin)
        assert status == 503 and error["status"] == "error" and "dependency" in error["message"]
        assert "total_incidents" not in error and "total_vulnerabilities" not in error
    for role in ("Security Analyst", "Regular User"):
        assert call(system["reports"], "/RitaAbouFares/reports/assets", system["tokens"][role])[0] == 403


def test_automatic_logs_and_public_vs_service_authorization(system):
    admin = system["tokens"]["Administrator"]
    assert call(system["identity"], "/TonyAbiHaidar/users/login", body={"identifier": "unknown_" + uuid4().hex, "password": "incorrect"}, method="POST")[0] == 401
    status, logs = call(system["audit"], "/RitaAbouFares/logs/search?action=LOGIN_FAILURE", admin)
    assert status == 200 and any(row["user_id"] is None for row in logs["items"])
    assert call(system["audit"], "/RitaAbouFares/logs/search", system["tokens"]["Security Analyst"])[0] == 200
    assert call(system["audit"], "/RitaAbouFares/logs", system["tokens"]["Security Analyst"])[0] == 403
    payload = {"user_id": system["ids"]["Administrator"], "action": "MANUAL_REVIEW", "description": "Actual integration-test manual record", "severity": "Information", "related_service": "users"}
    assert call(system["audit"], "/RitaAbouFares/logs", system["tokens"]["Regular User"], payload, "POST")[0] == 403
    status, record = call(system["audit"], "/RitaAbouFares/logs", admin, payload, "POST")
    assert status == 201
    path = "/RitaAbouFares/logs/" + str(record["id"])
    assert call(system["audit"], path, system["tokens"]["Security Analyst"])[0] == 200
    assert call(system["audit"], path, admin, {"description": "Cannot alter history"}, "PUT")[0] == 405
    assert call(system["audit"], path, system["tokens"]["Auditor"], method="DELETE")[0] == 403
    assert call(system["audit"], path, admin, method="DELETE")[0] == 200
    assert call(system["audit"], path, admin)[0] == 404
    assert call(system["audit"], "/RitaAbouFares/internal/logs", admin, {}, "POST")[0] == 401
    with closing(sqlite3.connect(system["folder"] / "audit.db")) as db:
        assert {"USER_CREATED", "LOGIN_SUCCESS", "LOGIN_FAILURE", "THREAT_CREATED", "ACCESS_DENIED"} <= {row[0] for row in db.execute("SELECT action FROM logs")}
        descriptions = " ".join(row[0] for row in db.execute("SELECT description FROM logs"))
    assert admin not in descriptions and system["secret"] not in descriptions


def test_empty_and_deleted_user_history_is_preserved(system):
    admin = system["tokens"]["Administrator"]
    password = secrets.token_urlsafe(24)
    username = "empty_" + uuid4().hex
    status, user = call(system["identity"], "/TonyAbiHaidar/users/register", admin,
        {"full_name": "History Test", "username": username, "email": username + "@example.test", "department": "Test", "role": "Regular User", "password": password}, "POST")
    assert status == 201
    path = "/RitaAbouFares/logs/user/" + str(user["id"])
    status, empty = call(system["audit"], path, admin)
    assert status == 200 and empty["items"] == []
    assert call(system["identity"], "/TonyAbiHaidar/users/login", body={"identifier": username, "password": password}, method="POST")[0] == 200
    assert call(system["identity"], "/TonyAbiHaidar/users/" + str(user["id"]), admin, method="DELETE")[0] == 200
    status, retained = call(system["audit"], path, admin)
    assert status == 200 and any(row["action"] == "LOGIN_SUCCESS" for row in retained["items"])
    assert call(system["identity"], "/RitaAbouFares/identity/users/" + str(user["id"]), admin)[0] == 404


def test_outage_retains_event_then_real_flush_replays_once(system):
    threats = system["apps"][2]
    saved_url = threats.config["AUDIT_URL"]
    threats.config["AUDIT_URL"] = "http://127.0.0.1:1/RitaAbouFares/internal/logs"
    try:
        status, record = call(system["threats"], "/RitaAbouFares/threats", system["tokens"]["Administrator"], indicator(), "POST")
        assert status == 201
        with closing(sqlite3.connect(system["folder"] / "threats-outbox.db")) as db:
            assert db.execute("SELECT COUNT(*) FROM pending_events").fetchone()[0] == 1
    finally:
        threats.config["AUDIT_URL"] = saved_url
    result = threats.test_cli_runner().invoke(args=["flush-audit"])
    assert result.exit_code == 0, result.output
    with closing(sqlite3.connect(system["folder"] / "threats-outbox.db")) as db:
        assert db.execute("SELECT COUNT(*) FROM pending_events").fetchone()[0] == 0
    with closing(sqlite3.connect(system["folder"] / "audit.db")) as db:
        assert db.execute("SELECT COUNT(*) FROM logs WHERE action='THREAT_CREATED' AND description=?", (f"Created threat {record['id']}",)).fetchone()[0] == 1


def test_real_report_connection_failure_and_timeout(system):
    reports = system["apps"][3]
    saved_url = reports.config["SERVICE_URLS"]["assets"]
    saved_timeout = reports.config["HTTP_TIMEOUT"]
    slow = Flask("controlled_timeout_test")
    @slow.get("/assets")
    def delayed_test_dependency():
        time.sleep(0.5)
        return jsonify([])
    server = make_server("127.0.0.1", 0, slow, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        reports.config["SERVICE_URLS"]["assets"] = "http://127.0.0.1:1/assets"
        status, error = call(system["reports"], "/RitaAbouFares/reports/assets", system["tokens"]["Administrator"])
        # Windows/firewall may time out instead of returning connection-refused.
        assert status in {503, 504} and error["status"] == "error"
        reports.config["SERVICE_URLS"]["assets"] = f"http://127.0.0.1:{server.server_port}/assets"
        reports.config["HTTP_TIMEOUT"] = 0.1
        status, error = call(system["reports"], "/RitaAbouFares/reports/assets", system["tokens"]["Administrator"])
        assert status == 504 and error["status"] == "error"
        assert "total_assets" not in error
    finally:
        reports.config["SERVICE_URLS"]["assets"] = saved_url
        reports.config["HTTP_TIMEOUT"] = saved_timeout
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _incident_actor(system, role, label):
    """Create/login a fresh actor through real HTTP; this is isolated test data."""
    password = secrets.token_urlsafe(24)
    username = "incident_" + label + "_" + uuid4().hex[:20]
    status, user = call(system["identity"], "/TonyAbiHaidar/users/register", system["tokens"]["Administrator"],
        {"full_name": "Incident integration " + label, "username": username,
         "email": username + "@example.test", "department": "Integration Test",
         "role": role, "password": password}, "POST")
    assert status == 201
    status, login = call(system["identity"], "/TonyAbiHaidar/users/login",
        body={"identifier": username, "password": password}, method="POST")
    assert status == 200
    assert login["user"]["id"] == user["id"]
    return {"id": user["id"], "token": login["access_token"], "password": password}


def test_incident_http_privacy_lifecycle_reports_and_audit_integration(system):
    """Exercise the fetched teammate service and Rita's real HTTP integration."""
    admin = system["tokens"]["Administrator"]
    auditor = system["tokens"]["Auditor"]
    incidents = system["incidents"]
    with closing(sqlite3.connect(system["folder"] / "audit.db")) as db:
        first_audit_id = db.execute("SELECT COALESCE(MAX(id), 0) FROM logs").fetchone()[0]

    reporter_one = _incident_actor(system, "Regular User", "reporter_one")
    reporter_two = _incident_actor(system, "Regular User", "reporter_two")
    analyst_one = _incident_actor(system, "Security Analyst", "analyst_one")
    analyst_two = _incident_actor(system, "Security Analyst", "analyst_two")
    actors = (reporter_one, reporter_two, analyst_one, analyst_two)

    status, asset = call(system["assets"], "/TonyAbiHaidar/assets", admin,
        {"name": "Incident integration asset " + uuid4().hex, "asset_type": "Server",
         "ip_address": "192.0.2.191", "department": "Integration Test",
         "owner_id": reporter_one["id"], "criticality": "Critical"}, "POST")
    assert status == 201
    payload = {"title": "HTTP incident " + uuid4().hex, "description": "Isolated incident integration record",
               "category": "Unauthorized Access", "severity": "Critical", "asset_id": asset["id"]}
    status, incident = call(incidents, "/TonyAbiHaidar/incidents", reporter_one["token"], payload, "POST")
    assert status == 201
    incident_id = incident["id"]
    path = "/TonyAbiHaidar/incidents/" + str(incident_id)
    assert incident["reporter_id"] == reporter_one["id"] and incident["status"] == "Open"
    assert incident["assigned_analyst_id"] is None
    status, other_incident = call(incidents, "/TonyAbiHaidar/incidents", reporter_two["token"],
        {**payload, "title": "Second HTTP incident " + uuid4().hex, "severity": "Low"}, "POST")
    assert status == 201
    other_path = "/TonyAbiHaidar/incidents/" + str(other_incident["id"])

    # Reporters can see their own records, never another reporter's incidents.
    assert call(incidents, path, reporter_one["token"])[0] == 200
    assert call(incidents, other_path, reporter_two["token"])[0] == 200
    assert call(incidents, path, reporter_two["token"])[0] == 403
    assert call(incidents, other_path, reporter_one["token"])[0] == 403
    assert call(incidents, "/TonyAbiHaidar/incidents", reporter_one["token"],
                {**payload, "reporter_id": reporter_two["id"]}, "POST")[0] == 403
    assert call(incidents, path)[0] == 401
    for actor in actors:
        assert call(incidents, "/TonyAbiHaidar/incidents", actor["token"])[0] == 403
    for token in (admin, auditor):
        status, rows = call(incidents, "/TonyAbiHaidar/incidents", token)
        assert status == 200 and {incident_id, other_incident["id"]} <= {row["id"] for row in rows}
        assert call(incidents, path, token)[0] == 200
    for analyst in (analyst_one, analyst_two):
        assert call(incidents, path, analyst["token"])[0] == 403

    # Administrator assignment must preserve the distinction between analysts.
    for token in (reporter_one["token"], analyst_one["token"], auditor):
        assert call(incidents, path + "/assign", token,
                    {"analyst_id": analyst_one["id"]}, "PUT")[0] == 403
    status, assigned = call(incidents, path + "/assign", admin,
                            {"analyst_id": analyst_one["id"]}, "PUT")
    assert status == 200 and assigned["assigned_analyst_id"] == analyst_one["id"]
    assert call(incidents, path, analyst_one["token"])[0] == 200
    assert call(incidents, path, analyst_two["token"])[0] == 403
    assert call(incidents, path + "/status", analyst_two["token"],
                {"status": "Under Investigation"}, "PUT")[0] == 403
    assert call(incidents, path + "/status", analyst_one["token"],
                {"status": "Closed"}, "PUT")[0] == 400
    assert call(incidents, path, admin)[1]["status"] == "Open"

    private_note = "Private test note " + secrets.token_urlsafe(24)
    for token in (analyst_two["token"], reporter_one["token"], auditor):
        assert call(incidents, path + "/notes", token, {"content": private_note}, "POST")[0] == 403
    status, note = call(incidents, path + "/notes", analyst_one["token"], {"content": private_note}, "POST")
    assert status == 201 and note["incident_id"] == incident_id and note["analyst_id"] == analyst_one["id"]
    status, admin_note = call(incidents, path + "/notes", admin, {"content": private_note}, "POST")
    assert status == 201 and admin_note["incident_id"] == incident_id
    assert admin_note["analyst_id"] == system["ids"]["Administrator"]
    if note["id"] == incident_id:
        # The regression must distinguish incident IDs from investigation-note IDs.
        note = admin_note
    assert note["id"] != incident_id and note["incident_id"] == incident_id
    status, detail = call(incidents, path, analyst_one["token"])
    assert status == 200 and any(row["id"] == note["id"] for row in detail["investigation_notes"])

    resolved_at = None
    for next_status in ("Under Investigation", "Mitigated", "Resolved", "Closed"):
        status, updated = call(incidents, path + "/status", analyst_one["token"],
                               {"status": next_status}, "PUT")
        assert status == 200 and updated["status"] == next_status
        if next_status == "Resolved":
            resolved_at = updated["resolved_at"]
            assert isinstance(resolved_at, str) and resolved_at
        elif next_status == "Closed":
            assert updated["resolved_at"] == resolved_at
        else:
            assert updated["resolved_at"] is None
    assert call(incidents, path + "/status", analyst_one["token"], {"status": "Open"}, "PUT")[0] == 400
    assert call(incidents, path, admin)[1]["status"] == "Closed"
    assert call(incidents, other_path + "/status", admin, {"status": "Under Investigation"}, "PUT")[0] == 200

    # Reports use all actual incidents and the existing identities over HTTP.
    with closing(sqlite3.connect(system["folder"] / "identity.db")) as db:
        actual_incidents = db.execute("SELECT severity,status FROM incidents").fetchall()
        user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        asset_count = db.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    with closing(sqlite3.connect(system["folder"] / "threats.db")) as db:
        threat_count = db.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
        critical_threat_count = db.execute("SELECT COUNT(*) FROM threats WHERE severity='Critical'").fetchone()[0]
    severity_counts = Counter(row[0] for row in actual_incidents)
    status_counts = Counter(row[1] for row in actual_incidents)
    for token in (admin, auditor):
        status, report = call(system["reports"], "/RitaAbouFares/reports/incidents", token)
        assert status == 200 and report["total_incidents"] == len(actual_incidents)
        assert report["incidents_by_severity"] == {level: severity_counts[level] for level in ("Low", "Medium", "High", "Critical")}
        assert report["incidents_by_status"] == {state: status_counts[state] for state in ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")}
        status, summary = call(system["reports"], "/RitaAbouFares/reports/summary", token)
        assert status == 200
        assert summary["total_users"] == user_count and summary["total_assets"] == asset_count
        assert summary["total_incidents"] == len(actual_incidents) and summary["open_incidents"] == status_counts["Open"]
        assert summary["total_threats"] == threat_count and summary["critical_threats"] == critical_threat_count
    for actor in actors:
        for report_name in ("incidents", "summary"):
            assert call(system["reports"], "/RitaAbouFares/reports/" + report_name, actor["token"])[0] == 403

    # Read actual audit API pages; these events must have reached the audit DB.
    events = []
    link = "/RitaAbouFares/logs/search?related_service=incidents&page_size=100"
    seen = set()
    while link is not None:
        assert link not in seen
        seen.add(link)
        status, page = call(system["audit"], link, admin)
        assert status == 200
        events.extend(row for row in page["items"] if row["id"] > first_audit_id)
        link = page["next"]
    target_suffix = "resource " + str(incident_id)
    target_events = [row for row in events if row["description"].endswith(target_suffix)]
    actions = Counter(row["action"] for row in target_events)
    assert actions["INCIDENT_CREATED"] == 1
    assert actions["INCIDENT_ASSIGNED"] == 1
    assert actions["INCIDENT_STATUS_CHANGED"] == 4
    assert actions["INCIDENT_NOTE_ADDED"] >= 1
    assert any(row["action"] == "INCIDENT_NOTE_ADDED" and row["user_id"] == analyst_one["id"] for row in target_events)
    assert any(row["action"] == "ACCESS_DENIED" and row["related_service"] == "incidents" for row in events)
    descriptions = " ".join(row["description"] for row in events)
    assert private_note not in descriptions
    for actor in actors:
        assert actor["password"] not in descriptions and actor["token"] not in descriptions
    assert admin not in descriptions and system["secret"] not in descriptions
    with closing(sqlite3.connect(system["folder"] / "audit.db")) as db:
        persisted_ids = {row[0] for row in db.execute("SELECT id FROM logs WHERE related_service='incidents'")}
    assert {row["id"] for row in events} <= persisted_ids


def test_incident_reports_fail_explicitly_when_configured_dependency_is_removed(system):
    """A successful integration must retain explicit unavailable-dependency behavior."""
    reports = system["apps"][3]
    saved_url = reports.config["SERVICE_URLS"]["incidents"]
    assert saved_url
    reports.config["SERVICE_URLS"]["incidents"] = ""
    try:
        for report_name in ("incidents", "summary"):
            status, error = call(system["reports"], "/RitaAbouFares/reports/" + report_name,
                                 system["tokens"]["Administrator"])
            assert status == 503 and error["status"] == "error"
            assert "incidents" in error["message"] and "dependency" in error["message"]
            assert "total_incidents" not in error and "total_users" not in error
    finally:
        reports.config["SERVICE_URLS"]["incidents"] = saved_url


@pytest.mark.parametrize("system", ["shared"], indirect=True)
def test_shared_database_http_writes_audits_and_reports(system):
    """The shared SQLite file contains only isolated, real HTTP test records."""
    from pathlib import Path
    paths = [Path(app.config["DATABASE"]).resolve() for app in system["apps"][:3]]
    assert paths[0] == paths[1] == paths[2]
    shared_path = paths[0]
    admin = system["tokens"]["Administrator"]
    status, asset = call(system["assets"], "/TonyAbiHaidar/assets", admin,
        {"name": "Shared-file asset " + uuid4().hex, "asset_type": "Server", "ip_address": "192.0.2.192",
         "department": "Integration Test", "owner_id": system["ids"]["Administrator"], "criticality": "Critical"}, "POST")
    assert status == 201
    status, incident = call(system["incidents"], "/TonyAbiHaidar/incidents", admin,
        {"title": "Shared-file incident", "description": "Isolated shared-database integration record",
         "category": "Malware", "severity": "High", "asset_id": asset["id"]}, "POST")
    assert status == 201 and incident["status"] == "Open"
    status, threat = call(system["threats"], "/RitaAbouFares/threats", admin, indicator(), "POST")
    assert status == 201
    status, log = call(system["audit"], "/RitaAbouFares/logs", admin,
        {"user_id": system["ids"]["Administrator"], "action": "SHARED_DATABASE_REVIEW", "description": "Shared-file test",
         "severity": "Information", "related_service": "reports"}, "POST")
    assert status == 201
    assert call(system["threats"], "/RitaAbouFares/threats", system["tokens"]["Regular User"])[0] == 403
    status, audit_page = call(system["audit"], "/RitaAbouFares/logs/search?related_service=threats&page_size=500", admin)
    assert status == 200
    assert {"THREAT_CREATED", "ACCESS_DENIED"} <= {row["action"] for row in audit_page["items"]}
    with closing(sqlite3.connect(shared_path)) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"users", "sessions", "assets", "incidents", "investigation_notes", "threats", "logs"} <= tables
        totals = {table: db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
                  for table in ("users", "assets", "incidents", "threats", "logs")}
        open_incidents = db.execute("SELECT COUNT(*) FROM incidents WHERE status='Open'").fetchone()[0]
        critical_threats = db.execute("SELECT COUNT(*) FROM threats WHERE severity='Critical'").fetchone()[0]
        severity_counts = Counter(row[0] for row in db.execute("SELECT severity FROM threats"))
        actions = Counter(row[0] for row in db.execute("SELECT action FROM logs"))
        assert db.execute("SELECT asset_id FROM incidents WHERE id=?", (incident["id"],)).fetchone()[0] == asset["id"]
        assert db.execute("SELECT id FROM threats WHERE id=?", (threat["id"],)).fetchone()[0] == threat["id"]
        assert db.execute("SELECT action FROM logs WHERE id=?", (log["id"],)).fetchone()[0] == "SHARED_DATABASE_REVIEW"
    assert {"LOGIN_SUCCESS", "USER_CREATED", "ASSET_CREATED", "INCIDENT_CREATED", "THREAT_CREATED", "ACCESS_DENIED"} <= set(actions)
    status, summary = call(system["reports"], "/RitaAbouFares/reports/summary", admin)
    assert status == 200
    for table in ("users", "assets", "incidents", "threats"):
        assert summary["total_" + table] == totals[table]
    assert summary["open_incidents"] == open_incidents and summary["critical_threats"] == critical_threats
    status, report = call(system["reports"], "/RitaAbouFares/reports/threats", system["tokens"]["Auditor"])
    assert status == 200 and report["total_threats"] == totals["threats"]
    assert report["threats_by_severity"] == {level: severity_counts[level] for level in ("Low", "Medium", "High", "Critical")}
    status, activity = call(system["reports"], "/RitaAbouFares/reports/activity", admin)
    assert status == 200 and activity["total_activities"] == totals["logs"]
    assert activity["login_attempts"] == actions["LOGIN_SUCCESS"] + actions["LOGIN_FAILURE"]
    assert activity["failed_login_attempts"] == actions["LOGIN_FAILURE"]
    assert activity["most_performed_actions"] == [{"action": action, "count": count}
        for action, count in sorted(actions.items(), key=lambda item: (-item[1], item[0]))]
    # Queues must be drained: successful HTTP writes must not hide a shared-file lock.
    for app in system["apps"]:
        outbox = Path(app.config["AUDIT_OUTBOX"])
        if outbox.exists():
            with closing(sqlite3.connect(outbox)) as db:
                assert db.execute("SELECT COUNT(*) FROM pending_events").fetchone()[0] == 0


def test_separate_assets_and_incidents_services_check_dependencies_over_http(system):
    """Assets (own port) and incidents (own port) reach identity/assets only through HTTP."""
    admin, regular = system["tokens"]["Administrator"], system["tokens"]["Regular User"]
    assets, incidents = system["assets"], system["incidents"]
    status, asset = call(assets, "/TonyAbiHaidar/assets", admin,
        {"name": "Split-service asset " + uuid4().hex, "asset_type": "Server", "ip_address": "192.0.2.201",
         "department": "Test", "owner_id": system["ids"]["Administrator"], "criticality": "High"}, "POST")
    assert status == 201
    # The identity process no longer hosts these routes.
    assert call(system["identity"], "/TonyAbiHaidar/assets", admin)[0] == 404
    assert call(system["identity"], "/TonyAbiHaidar/incidents", admin)[0] == 404
    # An owner that does not exist is rejected by the identity service lookup.
    assert call(assets, "/TonyAbiHaidar/assets", admin, {**{k: asset[k] for k in ("name", "asset_type", "ip_address", "department", "criticality")},
                                           "owner_id": 999999}, "POST")[0] == 404
    # Regular Users cannot read /assets/{id}, yet can still report against an existing asset.
    assert call(assets, "/TonyAbiHaidar/assets/" + str(asset["id"]), regular)[0] == 403
    payload = {"title": "Split incident " + uuid4().hex, "description": "Cross-service validation",
               "category": "Malware", "severity": "High", "asset_id": asset["id"]}
    status, incident = call(incidents, "/TonyAbiHaidar/incidents", regular, payload, "POST")
    assert status == 201
    assert call(incidents, "/TonyAbiHaidar/incidents", regular, {**payload, "asset_id": 999999}, "POST")[0] == 404
    assert call(incidents, "/TonyAbiHaidar/incidents", admin, {**payload, "reporter_id": 999999}, "POST")[0] == 404
    # The internal asset lookup requires the shared service credential.
    internal = "/TonyAbiHaidar/assets/internal/" + str(asset["id"])
    assert call(assets, internal)[0] == 401
    assert call(assets, internal, headers={"X-Service-Token": "wrong"})[0] == 401
    assert call(assets, internal, regular)[0] == 401
    assert call(assets, internal, headers={"X-Service-Token": system["secret"]})[0] == 200
    assert call(assets, "/TonyAbiHaidar/assets/internal/999999", headers={"X-Service-Token": system["secret"]})[0] == 404
    # Assignment checks the analyst's role through the identity service.
    path = "/TonyAbiHaidar/incidents/" + str(incident["id"]) + "/assign"
    assert call(incidents, path, admin, {"analyst_id": system["ids"]["Auditor"]}, "PUT")[0] == 400
    assert call(incidents, path, admin, {"analyst_id": 999999}, "PUT")[0] == 404
    assert call(incidents, path, admin, {"analyst_id": system["ids"]["Security Analyst"]}, "PUT")[0] == 200
    # Tokens issued by the identity service are validated remotely by the other services.
    assert call(incidents, "/TonyAbiHaidar/incidents", "invalid-token")[0] == 401
    assert call(assets, "/TonyAbiHaidar/assets", "invalid-token")[0] == 401


def test_administrator_assigns_and_removes_roles_with_audit_and_safeguards(system):
    """Role assignment/removal through PUT /users/{id}, audited as ROLE_CHANGED."""
    base, admin = system["identity"], system["tokens"]["Administrator"]
    password = secrets.token_urlsafe(24)
    name = "role_" + uuid4().hex[:8]
    status, user = call(base, "/TonyAbiHaidar/users/register", None,
        {"full_name": "Role Subject", "username": name, "email": name + "@example.test",
         "department": "Test", "password": password}, "POST")
    assert status == 201 and user["role"] == "Regular User"
    path = "/TonyAbiHaidar/users/" + str(user["id"])
    status, login = call(base, "/TonyAbiHaidar/users/login", body={"identifier": name, "password": password}, method="POST")
    token = login["access_token"]
    # A user can never change their own role or status, and unknown values are rejected.
    assert call(base, path, token, {"role": "Administrator"}, "PUT")[0] == 403
    assert call(base, path, token, {"account_status": "Active"}, "PUT")[0] == 403
    assert call(base, path, admin, {"role": "Superuser"}, "PUT")[0] == 400
    assert call(base, path, admin, {"account_status": "Banned"}, "PUT")[0] == 400
    assert call(base, path, admin, {"password_hash": "x"}, "PUT")[0] == 400
    # Assign, then remove, a privileged role.
    status, updated = call(base, path, admin, {"role": "Security Analyst"}, "PUT")
    assert status == 200 and updated["role"] == "Security Analyst"
    assert call(base, "/TonyAbiHaidar/users", token)[0] == 403          # analysts have no user management
    assert call(system["assets"], "/TonyAbiHaidar/assets/search", token)[0] == 200  # the new role applies immediately
    status, updated = call(base, path, admin, {"role": "Regular User"}, "PUT")
    assert status == 200 and updated["role"] == "Regular User"
    assert call(system["assets"], "/TonyAbiHaidar/assets/search", token)[0] == 403
    # An administrator cannot demote or suspend their own account.
    assert call(base, "/TonyAbiHaidar/users/" + str(system["ids"]["Administrator"]), admin, {"role": "Auditor"}, "PUT")[0] == 400
    # Suspending revokes access at once; reactivating restores it.
    assert call(base, path, admin, {"account_status": "Suspended"}, "PUT")[0] == 200
    assert call(base, "/TonyAbiHaidar/users/" + name, token)[0] == 401
    assert call(base, "/TonyAbiHaidar/users/login", body={"identifier": name, "password": password}, method="POST")[0] == 403
    assert call(base, path, admin, {"account_status": "Active"}, "PUT")[0] == 200
    assert call(base, "/TonyAbiHaidar/users/login", body={"identifier": name, "password": password}, method="POST")[0] == 200
    # Each change is in the audit log with the acting administrator.
    deadline = time.time() + 5
    while time.time() < deadline:
        with closing(sqlite3.connect(system["folder"] / "audit.db")) as db:
            rows = db.execute("SELECT action, user_id FROM logs WHERE description LIKE ?",
                              (f"%resource {user['id']}",)).fetchall()
        if sum(1 for action, _ in rows if action == "ROLE_CHANGED") >= 2:
            break
        time.sleep(0.2)
    assert sum(1 for action, uid in rows if action == "ROLE_CHANGED" and uid == system["ids"]["Administrator"]) == 2


@pytest.mark.parametrize("system", ["shared"], indirect=True)
def test_audit_logs_user_id_is_a_real_foreign_key_that_preserves_history(system):
    """With the identity tables in the same file, logs.user_id REFERENCES users(id) ON DELETE SET NULL."""
    from datetime import datetime, timezone
    admin = system["tokens"]["Administrator"]
    password = secrets.token_urlsafe(24)
    username = "fk_" + uuid4().hex[:12]
    status, user = call(system["identity"], "/TonyAbiHaidar/users/register", admin,
        {"full_name": "FK Test", "username": username, "email": username + "@example.test", "department": "Test",
         "role": "Regular User", "password": password}, "POST")
    assert status == 201
    assert call(system["identity"], "/TonyAbiHaidar/users/login", body={"identifier": username, "password": password}, method="POST")[0] == 200
    shared = system["apps"][1].config["DATABASE"]
    deadline = time.time() + 5
    while time.time() < deadline:
        with closing(sqlite3.connect(shared)) as db:
            if db.execute("SELECT COUNT(*) FROM logs WHERE user_id = ?", (user["id"],)).fetchone()[0]:
                break
        time.sleep(0.1)
    with closing(sqlite3.connect(shared)) as db:
        foreign_keys = db.execute("PRAGMA foreign_key_list(logs)").fetchall()
        assert [(row[2], row[3], row[4], row[6]) for row in foreign_keys] == [("users", "user_id", "id", "SET NULL")]
        total_before = db.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        owned = db.execute("SELECT COUNT(*) FROM logs WHERE user_id = ?", (user["id"],)).fetchone()[0]
        assert owned >= 1
        # Audit rows stay immutable: only the FK action may clear user_id.
        db.execute("PRAGMA foreign_keys = ON")
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            db.execute("UPDATE logs SET description = 'tampered' WHERE user_id = ?", (user["id"],))
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            db.execute("UPDATE logs SET user_id = ? WHERE user_id = ?", (system["ids"]["Administrator"], user["id"]))
    # Trusted ingestion for a nonexistent actor keeps the record and clears the reference.
    event = {"user_id": 987654, "action": "ORPHAN_ACTOR_EVENT", "description": "Event for a deleted account", "severity": "Information",
             "related_service": "users", "event_id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat()}
    status, stored = call(system["audit"], "/RitaAbouFares/internal/logs", None, event, "POST", {"X-Service-Token": system["secret"]})
    assert status in (200, 201) and stored["user_id"] is None and "no longer exists" in stored["description"]
    # Deleting the user succeeds and keeps every audit row; only the actor reference becomes NULL.
    assert call(system["identity"], "/TonyAbiHaidar/users/" + str(user["id"]), admin, method="DELETE")[0] == 200
    with closing(sqlite3.connect(shared)) as db:
        assert db.execute("SELECT COUNT(*) FROM logs WHERE user_id = ?", (user["id"],)).fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM logs").fetchone()[0] >= total_before + 1
        assert db.execute("SELECT COUNT(*) FROM logs WHERE action = 'LOGIN_SUCCESS' AND user_id IS NULL").fetchone()[0] >= 1


def test_legacy_logs_table_is_rebuilt_with_the_foreign_key_without_losing_rows(tmp_path):
    """init-db upgrades a logs table created before the FK existed, nulling unknown actors."""
    path = tmp_path / "legacy.db"
    app = audit_factory({"TESTING": True, "DATABASE": str(path), "AUDIT_OUTBOX": str(tmp_path / "o.db")})
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0  # standalone: logical reference
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA foreign_key_list(logs)").fetchall() == []
        db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT)")
        db.execute("INSERT INTO users(username) VALUES ('kept')")
        for number, actor in enumerate((1, 42, None)):
            db.execute("INSERT INTO logs(user_id, action, description, timestamp, severity, related_service, event_id) VALUES (?,?,?,?,?,?,?)",
                       (actor, "A%d" % number, "legacy row", "2026-01-01T00:00:00.000000Z", "Information", "users", str(uuid4())))
        db.commit()
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0  # users now present: upgrade
    with closing(sqlite3.connect(path)) as db:
        assert len(db.execute("PRAGMA foreign_key_list(logs)").fetchall()) == 1
        assert db.execute("SELECT id, user_id FROM logs ORDER BY id").fetchall() == [(1, 1), (2, None), (3, None)]
        assert db.execute("SELECT name FROM sqlite_master WHERE name = 'logs_unlinked'").fetchone() is None
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0  # idempotent

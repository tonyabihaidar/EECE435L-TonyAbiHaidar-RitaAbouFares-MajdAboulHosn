"""Real-HTTP test system for Majd's integration tests.

The call() helper and system fixture are adapted from the team's Sprint 1
tests/test_http_integration.py (removed from main in d0d1696), so these tests no longer
depend on a teammate's test module."""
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
    # Functional service scenarios create many users; throttling is tested separately.
    identity = identity_factory({**settings("identity"), "AUDIT_URL": audit_url + "/RitaAbouFares/internal/logs",
                                 "RATE_LIMIT_ENABLED": False})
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


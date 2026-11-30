"""Lab 7 fixtures: isolated SQLite, explicit identities and captured audit delivery."""
from importlib import import_module

import pytest


@pytest.fixture
def identity_resolver():
    roles = {"admin": "Administrator", "analyst": "Security Analyst",
             "auditor": "Auditor", "regular": "Regular User"}
    return lambda token: ({"id": list(roles).index(token) + 1,
                           "role": roles[token], "account_status": "Active"}
                          if token in roles else None)


@pytest.fixture
def audit_events():
    return []


@pytest.fixture
def service_app(tmp_path, identity_resolver, audit_events):
    def factory(service, **overrides):
        module = "audit_logs" if service == "audit" else service
        config = dict(TESTING=True, DATABASE=str(tmp_path / (service + ".db")),
                      AUDIT_OUTBOX=str(tmp_path / (service + "-outbox.db")),
                      IDENTITY_RESOLVER=identity_resolver, AUDIT_SENDER=audit_events.append,
                      NOTIFICATIONS_ENABLED=False, AUDIT_ENABLED=True)
        config.update(overrides)
        app = import_module("app.services." + module).create_app(config)
        if service != "reports":
            result = app.test_cli_runner().invoke(args=["init-db"])
            assert result.exit_code == 0, result.output
        return app
    return factory

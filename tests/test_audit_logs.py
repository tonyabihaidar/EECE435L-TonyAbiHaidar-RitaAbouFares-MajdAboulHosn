"""Audit API/SQLite checks using temporary data and an injected identity resolver.

These checks execute this service through Flask's test client. Identity HTTP
availability and cross-process automatic logging are separate integration checks.
"""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from app.common.errors import ApiError
from app.database.connection import get_db
from app.services.audit_logs import create_app, init_db


BASE = "/RitaAbouFares"
ROLES = {"admin": "Administrator", "analyst": "Security Analyst", "auditor": "Auditor", "regular": "Regular User"}


def resolve_identity(token):
    if token not in ROLES:
        return None
    return {"id": list(ROLES).index(token) + 1, "role": ROLES[token], "account_status": "Active"}


class AuditLogChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app({
            "TESTING": True,
            "DATABASE": str(Path(self.temp.name) / "audit.db"),
            "AUDIT_OUTBOX": str(Path(self.temp.name) / "outbox.db"),
            "AUDIT_ENABLED": False,
            "AUDIT_INGEST_TOKEN": "test-only-service-credential",
            "IDENTITY_RESOLVER": resolve_identity,
        })
        with self.app.app_context():
            init_db()
        self.http = self.app.test_client()
        self.user_exists = patch(
            "app.services.audit_logs.service.ServiceClient.user_exists", return_value=True
        ).start()
        self.addCleanup(patch.stopall)

    @staticmethod
    def auth(token="admin"):
        return {"Authorization": "Bearer " + token}

    @staticmethod
    def manual(**changes):
        return {"user_id": 1, "action": "USER_CREATED", "description": "A test user was created",
                "severity": "Information", "related_service": "users", **changes}

    @staticmethod
    def event(**changes):
        return {"event_id": str(uuid4()), "user_id": None, "action": "LOGIN_FAILED",
                "description": "Authentication was rejected", "timestamp": "2026-10-15T00:00:00Z",
                "severity": "Warning", "related_service": "users", **changes}

    def create_manual(self, **changes):
        result = self.http.post(BASE + "/logs", json=self.manual(**changes), headers=self.auth())
        self.assertEqual(result.status_code, 201, result.get_json())
        return result.get_json()

    def ingest(self, event=None):
        return self.http.post(BASE + "/internal/logs", json=event if event is not None else self.event(),
                              headers={"X-Service-Token": "test-only-service-credential"})

    def test_manual_create_checks_real_user_contract_and_generates_fields(self):
        created = self.create_manual()
        self.assertGreater(created["id"], 0)
        self.assertTrue(created["timestamp"].endswith("Z"))
        self.assertEqual(created["user_id"], 1)
        self.assertIn("event_id", created)
        self.user_exists.assert_called_once_with(1)
        read = self.http.get(f"{BASE}/logs/{created['id']}", headers=self.auth("auditor"))
        self.assertEqual(read.get_json(), created)

    def test_every_public_endpoint_obeys_role_matrix(self):
        for token in ROLES:
            with self.subTest(role=token):
                created = self.create_manual()
                detail = f"{BASE}/logs/{created['id']}"
                cases = [
                    ("post", BASE + "/logs", {"admin"}, 201),
                    ("get", BASE + "/logs", {"admin", "auditor"}, 200),
                    ("get", detail, {"admin", "auditor", "analyst"}, 200),
                    ("get", BASE + "/logs/search", {"admin", "auditor", "analyst"}, 200),
                    ("get", BASE + "/logs/user/1", {"admin", "auditor"}, 200),
                    ("delete", detail, {"admin"}, 200),
                ]
                for method, path, allowed, success in cases:
                    with self.subTest(method=method, path=path):
                        kwargs = {"headers": self.auth(token)}
                        if method == "post":
                            kwargs["json"] = self.manual()
                        response = getattr(self.http, method)(path, **kwargs)
                        self.assertEqual(response.status_code, success if token in allowed else 403)

    def test_missing_and_invalid_bearer_are_rejected(self):
        paths = [("post", "/logs"), ("get", "/logs"), ("get", "/logs/search"),
                 ("get", "/logs/1"), ("delete", "/logs/1"), ("get", "/logs/user/1")]
        for headers in ({}, self.auth("invalid"), {"Authorization": "Basic bad"}):
            for method, path in paths:
                with self.subTest(headers=headers, method=method, path=path):
                    response = getattr(self.http, method)(BASE + path, headers=headers)
                    self.assertEqual(response.status_code, 401)

    def test_manual_validation_and_secret_or_system_field_rejection(self):
        bodies = [None, [], {}, self.manual(user_id=None), self.manual(user_id=True),
                  self.manual(user_id="1"), self.manual(user_id=0), self.manual(user_id=1 << 63),
                  self.manual(severity="High"), self.manual(related_service="arbitrary"),
                  self.manual(action=" "), self.manual(description="x" * 2001),
                  self.manual(password="must-not-be-stored"), self.manual(timestamp="2020-01-01T00:00:00Z"),
                  self.manual(event_id=str(uuid4()))]
        for body in bodies:
            with self.subTest(body=body):
                response = self.http.post(BASE + "/logs", json=body, headers=self.auth())
                self.assertEqual(response.status_code, 400, response.get_json())
        response = self.http.post(BASE + "/logs", data="{", content_type="application/json", headers=self.auth())
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.http.get(BASE + "/logs", headers=self.auth()).get_json()["items"], [])

    def test_unknown_user_and_unavailable_user_service_are_distinct(self):
        self.user_exists.return_value = False
        response = self.http.post(BASE + "/logs", json=self.manual(), headers=self.auth())
        self.assertEqual(response.status_code, 404)
        self.user_exists.side_effect = ApiError(503, "identity dependency unavailable")
        response = self.http.post(BASE + "/logs", json=self.manual(), headers=self.auth())
        self.assertEqual(response.status_code, 503)

    def test_internal_ingestion_is_service_authenticated_and_idempotent(self):
        event = self.event()
        first = self.ingest(event)
        self.assertEqual(first.status_code, 201, first.get_json())
        changed = {**event, "description": "Retry must not overwrite original", "severity": "Critical"}
        duplicate = self.ingest(changed)
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(first.get_json(), duplicate.get_json())
        self.assertIsNone(first.get_json()["user_id"])
        self.user_exists.assert_not_called()
        self.assertEqual(self.http.get(BASE + "/logs", headers=self.auth()).get_json()["pagination"]["total"], 1)
        self.assertFalse((Path(self.temp.name) / "outbox.db").exists())

    def test_internal_records_allow_deleted_actor_references(self):
        self.user_exists.return_value = False
        response = self.ingest(self.event(user_id=789, action="USER_DELETED"))
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["user_id"], 789)
        self.user_exists.assert_not_called()

    def test_internal_endpoint_rejects_user_tokens_bad_credentials_and_bad_events(self):
        for headers in ({}, self.auth(), {"X-Service-Token": "wrong"}):
            with self.subTest(headers=headers):
                response = self.http.post(BASE + "/internal/logs", json=self.event(), headers=headers)
                self.assertEqual(response.status_code, 401)
        for event in (self.event(event_id="not-a-uuid"), self.event(timestamp="2026-10-15T00:00:00"),
                      self.event(user_id=-1), self.event(secret="not accepted")):
            with self.subTest(event=event):
                self.assertEqual(self.ingest(event).status_code, 400)
        self.app.config["AUDIT_INGEST_TOKEN"] = ""
        self.assertEqual(self.ingest().status_code, 503)

    def test_utc_date_and_offset_ranges_have_inclusive_start_exclusive_end(self):
        events = [self.event(timestamp=value) for value in (
            "2026-10-14T23:59:59Z", "2026-10-15T03:00:00+03:00", "2026-10-15T23:59:59.999999Z", "2026-10-16T00:00:00Z")]
        ids = []
        for event in events:
            response = self.ingest(event)
            self.assertEqual(response.status_code, 201)
            ids.append(response.get_json()["id"])
        response = self.http.get(BASE + "/logs/search", query_string={"date": "2026-10-15"}, headers=self.auth("analyst"))
        self.assertEqual([row["id"] for row in response.get_json()["items"]], [ids[2], ids[1]])
        response = self.http.get(BASE + "/logs/search", query_string={"from": "2026-10-15T03:00:00+03:00", "to": "2026-10-16T00:00:00Z"}, headers=self.auth())
        self.assertEqual([row["id"] for row in response.get_json()["items"]], [ids[2], ids[1]])

    def test_search_filters_are_exact_and_combine_with_and(self):
        first = self.ingest(self.event(user_id=2)).get_json()
        self.ingest(self.event(user_id=1, action="LOGIN_SUCCEEDED", severity="Information"))
        self.ingest(self.event(user_id=2, action="THREAT_CREATED", severity="Information", related_service="threats"))
        filters = {"user_id": "2", "action": "LOGIN_FAILED", "severity": "Warning", "related_service": "users"}
        response = self.http.get(BASE + "/logs/search", query_string=filters, headers=self.auth("analyst"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["items"], [first])
        response = self.http.get(BASE + "/logs/search", query_string={"action": "LOGIN"}, headers=self.auth())
        self.assertEqual(response.get_json()["items"], [])
        response = self.http.get(BASE + "/logs/search", query_string={"action": "' OR 1=1 --"}, headers=self.auth())
        self.assertEqual(response.get_json()["items"], [])

    def test_invalid_filters_and_pagination_are_rejected(self):
        invalid = [{"date": "2026-02-30"}, {"date": "2026-1-1"}, {"date": "9999-12-31"},
                   {"date": "2026-10-15", "from": "2026-10-15T00:00:00Z"},
                   {"from": "2026-10-16T00:00:00Z", "to": "2026-10-15T00:00:00Z"},
                   {"from": "2026-10-15T00:00:00"}, {"user_id": "0"}, {"user_id": "1 OR 1=1"},
                   {"severity": "High"}, {"related_service": "not-a-service"}, {"unsupported": "value"},
                   {"page": "0"}, {"page_size": "501"}, {"user_id": "999999999999999999999999"}]
        for query in invalid:
            with self.subTest(query=query):
                response = self.http.get(BASE + "/logs/search", query_string=query, headers=self.auth())
                self.assertEqual(response.status_code, 400, response.get_json())
        response = self.http.get(BASE + "/logs/search?severity=Warning&severity=Critical", headers=self.auth())
        self.assertEqual(response.status_code, 400)

    def test_unknown_and_no_log_users_return_200_empty_history(self):
        for user_id in (1, 999):
            response = self.http.get(f"{BASE}/logs/user/{user_id}", headers=self.auth("auditor"))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json()["items"], [])
        self.user_exists.assert_not_called()
        self.assertEqual(self.http.get(BASE + "/logs/user/0", headers=self.auth()).status_code, 400)

    def test_pagination_and_tie_break_order_cover_all_records(self):
        ids = [self.ingest().get_json()["id"] for _ in range(3)]
        first = self.http.get(BASE + "/logs?page_size=2", headers=self.auth()).get_json()
        self.assertEqual([row["id"] for row in first["items"]], list(reversed(ids))[0:2])
        self.assertEqual(first["pagination"]["total"], 3)
        second = self.http.get(first["next"], headers=self.auth()).get_json()
        self.assertEqual([row["id"] for row in second["items"]], [ids[0]])
        self.assertIsNone(second["next"])

    def test_missing_ids_delete_and_database_immutability(self):
        record = self.create_manual()
        path = f"{BASE}/logs/{record['id']}"
        self.assertEqual(self.http.put(path, json={"severity": "Critical"}, headers=self.auth()).status_code, 405)
        with self.app.app_context():
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute("UPDATE logs SET description = ? WHERE id = ?", ("changed", record["id"]))
            get_db().rollback()
        self.assertEqual(self.http.get(path, headers=self.auth()).get_json(), record)
        self.assertEqual(self.http.delete(path, headers=self.auth("analyst")).status_code, 403)
        self.assertEqual(self.http.delete(path, headers=self.auth()).status_code, 200)
        self.assertEqual(self.http.get(path, headers=self.auth()).status_code, 404)
        self.assertEqual(self.http.delete(path, headers=self.auth()).status_code, 404)
        self.assertEqual(self.http.get(BASE + "/logs/0", headers=self.auth()).status_code, 400)
        self.assertEqual(self.http.get(BASE + "/logs/9223372036854775808", headers=self.auth()).status_code, 400)

    def test_schema_initialization_preserves_records(self):
        record = self.create_manual()
        with self.app.app_context():
            init_db()
            self.assertEqual(get_db().execute("SELECT COUNT(*) FROM logs").fetchone()[0], 1)
        self.assertEqual(self.http.get(f"{BASE}/logs/{record['id']}", headers=self.auth()).get_json(), record)


if __name__ == "__main__":
    unittest.main()

"""Security regression checks with in-memory HTTP stubs and temporary outboxes."""
from contextlib import closing
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import socket
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from flask import g, jsonify

from app.common.errors import ApiError
from app.common.service_runtime import (
    _NoRedirect, ServiceClient, audit_event, new_app, paginate,
    parse_timestamp, request_json, require_roles, require_service_token, utcnow,
)


class CommonSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.outbox = Path(self.temporary.name) / "events.db"
        self.app = new_app("reports", {
            "TESTING": True, "DATABASE": str(Path(self.temporary.name) / "unused.db"),
            "AUDIT_OUTBOX": str(self.outbox), "AUDIT_ENABLED": False,
            "AUDIT_INGEST_TOKEN": "example-test-secret", "HTTP_TIMEOUT": 1,
            "HTTP_MAX_BYTES": 4096,
            "SERVICE_URLS": {"users": "http://127.0.0.1:5999/users"},
        })

    def assert_error_status(self, status, function, *args, **kwargs):
        with self.assertRaises(ApiError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.status, status)
        return caught.exception

    def test_strict_timestamp_rejects_naive_and_out_of_range_offset(self):
        values = ("2026-10-15", "2026-10-15T12:00:00", "2026-10-15 12:00:00Z",
                  "2026-10-15T12:00:00+00:99", "2026-10-15T12:00:00+24:00",
                  "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00")
        for value in values:
            with self.subTest(timestamp=value):
                self.assert_error_status(400, parse_timestamp, value)

    def test_generated_timestamps_sort_chronologically_at_whole_second_boundary(self):
        earlier = datetime(2026, 10, 15, 12, 0, 0, 0, tzinfo=timezone.utc)
        later = earlier.replace(microsecond=1)
        with patch("app.common.service_runtime.datetime") as clock:
            clock.now.side_effect = [earlier, later]
            first, second = utcnow(), utcnow()
        self.assertLess(first, second)
        self.assertLess(parse_timestamp(first), parse_timestamp(second))

    def test_timestamp_normalizes_explicit_offset_to_utc(self):
        result = parse_timestamp("2026-10-15T15:00:00+03:00")
        self.assertEqual(result.isoformat(), "2026-10-15T12:00:00+00:00")
        self.assertEqual(result.tzinfo, timezone.utc)

    def test_malformed_identity_role_is_502_rather_than_server_exception(self):
        self.app.config["IDENTITY_RESOLVER"] = lambda token: {"id": 1, "role": []}

        @self.app.get("/protected")
        @require_roles("Administrator")
        def protected():
            return jsonify(ok=True)

        response = self.app.test_client().get("/protected", headers={"Authorization": "Bearer test-token"})
        self.assertEqual(response.status_code, 502)

    def test_service_authentication_rejects_unicode_supplied_header(self):
        @self.app.post("/internal")
        @require_service_token
        def internal():
            return jsonify(ok=True)

        response = self.app.test_client().post("/internal", headers={"X-Service-Token": "caf\u00e9"})
        self.assertEqual(response.status_code, 401)

    def test_service_authentication_requires_explicit_configured_secret(self):
        @self.app.post("/internal")
        @require_service_token
        def internal():
            return jsonify(ok=True)

        http = self.app.test_client()
        self.assertEqual(http.post("/internal").status_code, 401)
        self.assertEqual(http.post("/internal", headers={"X-Service-Token": "wrong"}).status_code, 401)
        self.assertEqual(http.post("/internal", headers={"X-Service-Token": "example-test-secret"}).status_code, 200)
        self.app.config["AUDIT_INGEST_TOKEN"] = ""
        self.assertEqual(http.post("/internal").status_code, 503)

    def test_pagination_rejects_extreme_digit_strings_without_int_conversion_error(self):
        with self.app.test_request_context("/items?page=" + "9" * 5000):
            self.assert_error_status(400, paginate, [])

    def test_pagination_preserves_filters_and_counts_real_rows(self):
        with self.app.test_request_context("/items?page=1&page_size=2&severity=Critical"):
            result = paginate([{"id": 1}, {"id": 2}, {"id": 3}])
        self.assertEqual(result["items"], [{"id": 1}, {"id": 2}])
        self.assertEqual(result["pagination"], {"page": 1, "page_size": 2, "total": 3, "pages": 2})
        self.assertIn("severity=Critical", result["next"])
        self.assertIn("page=2", result["next"])

    def test_collection_rejects_off_origin_changed_path_cycle_and_invalid_next(self):
        values = ("http://attacker.invalid/users?page=2", "/admin", "http://127.0.0.1:5999/users",
                  "http://[", "", 123, "/users?page=2#fragment")
        with self.app.app_context():
            for next_url in values:
                with self.subTest(next_url=next_url), patch("app.common.service_runtime.request_json", return_value={"items": [], "next": next_url}) as http:
                    self.assert_error_status(502, ServiceClient(token="test-token").collection, "users")
                    # The client must reject the next URL before another HTTP call.
                    self.assertEqual(http.call_count, 1)

    def test_collection_requires_supported_envelope_and_object_records(self):
        with self.app.app_context():
            for response in ({"items": []}, {"records": [], "next": None}, [None]):
                with self.subTest(response=response), patch("app.common.service_runtime.request_json", return_value=response):
                    self.assert_error_status(502, ServiceClient(token="test-token").collection, "users")

    def test_collection_maps_missing_service_to_503_and_preserves_denials(self):
        with self.app.app_context():
            self.assert_error_status(503, ServiceClient().collection, "vulnerabilities")
            for incoming, expected in ((404, 503), (401, 401), (403, 403), (504, 504)):
                with self.subTest(incoming=incoming), patch("app.common.service_runtime.request_json", side_effect=ApiError(incoming, "test")):
                    self.assert_error_status(expected, ServiceClient().collection, "users")

    def test_http_timeout_connection_and_invalid_json_errors_are_sanitized(self):
        errors = ((URLError(ConnectionRefusedError("test-only internal detail")), 503),
                  (URLError(socket.timeout("test-only internal detail")), 504),
                  (socket.timeout("test-only internal detail"), 504),
                  (HTTPError("http://localhost/users", 500, "test-only internal detail", {}, None), 502),
                  (HTTPError("http://localhost/users", 401, "test-only internal detail", {}, None), 401))
        with self.app.app_context():
            for error, status in errors:
                with self.subTest(error=type(error).__name__), patch("app.common.service_runtime.build_opener") as builder:
                    builder.return_value.open.side_effect = error
                    caught = self.assert_error_status(status, request_json, "GET", "http://localhost/users", service="users")
                    self.assertNotIn("test-only internal detail", caught.message)
            with patch("app.common.service_runtime.build_opener") as builder:
                builder.return_value.open.return_value = io.BytesIO(b"not-json")
                self.assert_error_status(502, request_json, "GET", "http://localhost/users")

    def test_http_caps_response_size_and_never_follows_redirects(self):
        self.app.config["HTTP_MAX_BYTES"] = 4
        with self.app.app_context(), patch("app.common.service_runtime.build_opener") as builder:
            builder.return_value.open.return_value = io.BytesIO(b"[12345]")
            self.assert_error_status(502, request_json, "GET", "http://localhost/users")
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "redirect", {}, "http://attacker.invalid"))

    def test_http_rejects_bad_config_urls_before_network_access(self):
        urls = ("file:///tmp/users", "http://name:password@localhost/users", "http://localhost/users#secret", "http://[")
        with self.app.app_context(), patch("app.common.service_runtime.build_opener") as builder:
            for url in urls:
                with self.subTest(url=url):
                    self.assert_error_status(503, request_json, "GET", url)
            builder.assert_not_called()

    def test_user_lookup_only_returns_false_for_actual_404(self):
        with self.app.app_context():
            for result in (None, {}, {"id": True}, {"id": 2}):
                with self.subTest(result=result), patch("app.common.service_runtime.request_json", return_value=result):
                    self.assert_error_status(502, ServiceClient(token="test-token").user_exists, 1)
            with patch("app.common.service_runtime.request_json", side_effect=ApiError(404, "missing")):
                self.assertFalse(ServiceClient(token="test-token").user_exists(1))

    def queued(self):
        with closing(sqlite3.connect(self.outbox)) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload FROM pending_events ORDER BY rowid")]

    def test_audit_outage_retains_event_with_real_actor_and_no_request_secrets(self):
        self.app.config.update(AUDIT_ENABLED=True, AUDIT_SENDER=lambda event: (_ for _ in ()).throw(ApiError(503, "offline")))
        with self.app.test_request_context("/resource", method="POST", json={"password": "test-only-password", "token": "test-only-body-token"},
                                           headers={"Authorization": "Bearer test-only-bearer"}):
            g.current_user = {"id": 7}
            audit_event("RESOURCE_UPDATED", "Updated resource 42")
            self.assertEqual(g.audit_delivery, "queued")
        events = self.queued()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["user_id"], 7)
        self.assertEqual(events[0]["action"], "RESOURCE_UPDATED")
        stored = json.dumps(events)
        for secret in ("test-only-password", "test-only-body-token", "test-only-bearer", "example-test-secret"):
            self.assertNotIn(secret, stored)

    def test_audit_anonymous_failure_has_null_actor_and_retry_retains_event_id(self):
        self.app.config.update(AUDIT_ENABLED=True, AUDIT_SENDER=lambda event: (_ for _ in ()).throw(ApiError(503, "offline")))
        with self.app.test_request_context("/login"):
            audit_event("LOGIN_FAILURE", "Login failed", related_service="users", severity="Warning")
        queued = self.queued()[0]
        self.assertIsNone(queued["user_id"])
        with patch("app.common.service_runtime.request_json", return_value={"id": 1}) as http:
            result = self.app.test_cli_runner().invoke(args=["flush-audit"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Delivered 1", result.output)
        self.assertEqual(http.call_args.kwargs["payload"]["event_id"], queued["event_id"])
        self.assertEqual(http.call_args.kwargs["headers"], {"X-Service-Token": "example-test-secret"})
        self.assertNotIn("token", http.call_args.kwargs)
        self.assertEqual(self.queued(), [])

    def test_audit_success_deletes_queued_event_and_queue_failure_does_not_crash_business_request(self):
        delivered = []
        self.app.config.update(AUDIT_ENABLED=True, AUDIT_SENDER=delivered.append)
        with self.app.test_request_context("/resource"):
            audit_event("RESOURCE_UPDATED", "Updated resource 42")
        self.assertEqual(len(delivered), 1)
        self.assertEqual(self.queued(), [])
        with self.app.test_request_context("/resource"), patch("app.common.service_runtime._outbox", side_effect=sqlite3.OperationalError("test-only failure")):
            audit_event("RESOURCE_UPDATED", "Updated resource 42")
            self.assertEqual(g.audit_delivery, "failed")

    def test_failed_outbox_flush_preserves_pending_event(self):
        self.app.config.update(AUDIT_ENABLED=True, AUDIT_SENDER=lambda event: (_ for _ in ()).throw(ApiError(503, "offline")))
        with self.app.test_request_context("/resource"):
            audit_event("RESOURCE_UPDATED", "Updated resource 42")
        before = self.queued()
        with patch("app.common.service_runtime.request_json", side_effect=ApiError(503, "offline")):
            result = self.app.test_cli_runner().invoke(args=["flush-audit"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertEqual(self.queued(), before)


if __name__ == "__main__":
    unittest.main()

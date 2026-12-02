"""Reports checks using explicit test fixtures, never fabricated project records."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.common.errors import ApiError
from app.common.service_runtime import ServiceClient
from app.services.reports import create_app
from app.services.reports.service import ReportsService


GENERATED_AT = "2026-10-15T12:00:00Z"
REPORT_NAMES = ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity")


def fixtures():
    """Small in-memory fixtures; these are not records from the user's database."""
    return {
        "users": [{"id": 1}, {"id": 2}],
        "assets": [
            {"id": 1, "asset_type": "Server", "criticality": "Critical"},
            {"id": 2, "asset_type": "Server", "criticality": "High"},
            {"id": 3, "asset_type": "Cloud Resource", "criticality": "Medium"},
        ],
        "incidents": [
            {"id": 1, "severity": "Critical", "status": "Open"},
            {"id": 2, "severity": "High", "status": "Under Investigation"},
            {"id": 3, "severity": "High", "status": "Resolved"},
            {"id": 4, "severity": "Low", "status": "Closed"},
        ],
        "threats": [
            {"id": 1, "severity": "Critical", "threat_type": "Domain", "date_added": "2026-10-08T12:00:00Z"},
            {"id": 2, "severity": "Low", "threat_type": "IP Address", "date_added": "2026-10-08T11:59:59Z"},
            {"id": 3, "severity": "High", "threat_type": "File Hash", "date_added": GENERATED_AT},
            {"id": 4, "severity": "Critical", "threat_type": "Domain", "date_added": "2026-10-15T12:00:01Z"},
            {"id": 5, "severity": "High", "threat_type": "Other Indicators", "date_added": "2026-10-15T15:00:00+03:00"},
        ],
        "logs": [
            {"id": 1, "user_id": 1, "action": "LOGIN_SUCCESS", "severity": "Information", "timestamp": "2026-10-15T11:00:00Z"},
            {"id": 2, "user_id": None, "action": "LOGIN_FAILURE", "severity": "Warning", "timestamp": "2026-10-15T11:00:00Z"},
            {"id": 3, "user_id": 1, "action": "THREAT_CREATED", "severity": "Information", "timestamp": "2026-10-08T12:00:00Z"},
            {"id": 4, "user_id": 2, "action": "THREAT_CREATED", "severity": "Information", "timestamp": "2026-10-08T11:59:59Z"},
        ],
        "vulnerabilities": [
            {"id": 1, "severity": "Critical", "status": "Open"},
            {"id": 2, "severity": "Medium", "status": "In Progress"},
            {"id": 3, "severity": "Critical", "status": "Resolved"},
        ],
    }


class FixtureClient:
    def __init__(self, records=None, failure=None):
        self.records = fixtures() if records is None else records
        self.failure = failure or {}
        self.calls = []

    def collection(self, service):
        self.calls.append(service)
        if service in self.failure:
            raise self.failure[service]
        return deepcopy(self.records[service])


class ReportsCalculationTests(unittest.TestCase):
    def setUp(self):
        self.client = FixtureClient()
        self.service = ReportsService(self.client)
        self.clock = patch("app.services.reports.service.utcnow", return_value=GENERATED_AT)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def test_summary_uses_every_required_service_and_real_collection_lengths(self):
        result = self.service.summary()
        self.assertEqual(self.client.calls, ["users", "assets", "incidents", "threats", "logs"])
        self.assertEqual({key: result[key] for key in (
            "total_users", "total_assets", "total_incidents", "open_incidents", "total_threats", "critical_threats"
        )}, {"total_users": 2, "total_assets": 3, "total_incidents": 4, "open_incidents": 1,
             "total_threats": 5, "critical_threats": 2})
        self.assertEqual([row["id"] for row in result["recent_activities"]], [2, 1, 3])
        self.assertEqual(result["generated_at"], GENERATED_AT)

    def test_incident_distributions_match_fixture_records(self):
        result = self.service.incidents()
        self.assertEqual(result["total_incidents"], 4)
        self.assertEqual(result["incidents_by_severity"], {"Low": 1, "Medium": 0, "High": 2, "Critical": 1})
        self.assertEqual(result["incidents_by_status"], {
            "Open": 1, "Under Investigation": 1, "Mitigated": 0, "Resolved": 1, "Closed": 1,
        })

    def test_assets_are_grouped_and_criticality_is_counted(self):
        result = self.service.assets()
        self.assertEqual(result["total_assets"], 3)
        self.assertEqual(result["critical_assets"], 1)
        self.assertEqual(result["assets_by_type"]["Server"], 2)
        self.assertEqual(result["assets_by_type"]["Cloud Resource"], 1)
        self.assertEqual(sum(result["assets_by_type"].values()), 3)

    def test_threat_recent_window_is_inclusive_timezone_aware_and_stably_sorted(self):
        result = self.service.threats()
        self.assertEqual(result["total_threats"], 5)
        self.assertEqual(result["threats_by_type"]["Domain"], 2)
        self.assertEqual(result["threats_by_severity"]["Critical"], 2)
        # IDs 3 and 5 have the same instant despite different timezone offsets.
        self.assertEqual([row["id"] for row in result["recent_threats"]], [5, 3, 1])
        self.assertEqual(result["recent_window"], {
            "from": "2026-10-08T12:00:00Z", "to": GENERATED_AT, "inclusive": True,
        })

    def test_vulnerability_report_contract_and_critical_records(self):
        result = self.service.vulnerabilities()
        self.assertEqual(result["total_vulnerabilities"], 3)
        self.assertEqual(result["vulnerabilities_by_severity"]["Critical"], 2)
        self.assertEqual(result["vulnerabilities_by_status"]["In Progress"], 1)
        self.assertEqual(result["critical_vulnerability_count"], 2)
        self.assertEqual([row["id"] for row in result["critical_vulnerabilities"]], [1, 3])

    def test_activity_uses_exact_login_events_and_ranks_actions(self):
        result = self.service.activity()
        self.assertEqual(result["total_activities"], 4)
        self.assertEqual(result["login_attempts"], 2)
        self.assertEqual(result["failed_login_attempts"], 1)
        self.assertEqual(result["most_performed_actions"], [
            {"action": "THREAT_CREATED", "count": 2},
            {"action": "LOGIN_FAILURE", "count": 1},
            {"action": "LOGIN_SUCCESS", "count": 1},
        ])

    def test_empty_successful_collections_are_real_zero_reports(self):
        self.client.records = {service: [] for service in fixtures()}
        for name in REPORT_NAMES:
            with self.subTest(report=name):
                result = getattr(self.service, name)()
                self.assertEqual(result["generated_at"], GENERATED_AT)
                total_fields = {key: value for key, value in result.items() if key.startswith("total_")}
                self.assertTrue(total_fields)
                self.assertTrue(all(value == 0 for value in total_fields.values()))

    def test_dependency_errors_are_preserved_without_zero_fallback(self):
        for status in (401, 403, 502, 503, 504):
            with self.subTest(status=status):
                self.client.failure = {"vulnerabilities": ApiError(status, "Test dependency failure")}
                with self.assertRaises(ApiError) as caught:
                    self.service.vulnerabilities()
                self.assertEqual(caught.exception.status, status)

    def test_summary_fails_if_incident_dependency_is_missing(self):
        self.client.failure["incidents"] = ApiError(503, "incidents dependency is not configured")
        with self.assertRaises(ApiError) as caught:
            self.service.summary()
        self.assertEqual(caught.exception.status, 503)

    def test_invalid_collections_missing_ids_and_duplicate_ids_are_bad_gateway(self):
        invalid = ({"items": []}, [None], [{}], [{"id": True}], [{"id": 0}], [{"id": "1"}],
                   [{"id": 1}, {"id": 1}])
        for records in invalid:
            with self.subTest(records=records):
                self.client.records["users"] = records
                with self.assertRaises(ApiError) as caught:
                    self.service.summary()
                self.assertEqual(caught.exception.status, 502)

    def test_invalid_group_fields_and_enums_are_not_silently_dropped(self):
        cases = (
            ("incidents", "incidents", {"id": 1, "severity": "High"}),
            ("incidents", "incidents", {"id": 1, "severity": "High", "status": "Unknown"}),
            ("assets", "assets", {"id": 1, "criticality": "Unknown", "asset_type": "Server"}),
            ("assets", "assets", {"id": 1, "criticality": "Low", "asset_type": []}),
            ("threats", "threats", {"id": 1, "severity": "Critical", "threat_type": "Alien", "date_added": GENERATED_AT}),
            ("vulnerabilities", "vulnerabilities", {"id": 1, "severity": "High", "status": "Mitigated"}),
        )
        for report, source, record in cases:
            with self.subTest(report=report, record=record):
                self.client.records = fixtures()
                self.client.records[source] = [record]
                with self.assertRaises(ApiError) as caught:
                    getattr(self.service, report)()
                self.assertEqual(caught.exception.status, 502)

    def test_missing_invalid_and_naive_timestamps_are_bad_gateway(self):
        for stamp in (None, "2026-10-15", "2026-10-15T12:00:00", "not a timestamp", 123):
            with self.subTest(timestamp=stamp):
                self.client.records["threats"][0]["date_added"] = stamp
                with self.assertRaises(ApiError) as caught:
                    self.service.threats()
                self.assertEqual(caught.exception.status, 502)

    def test_invalid_log_action_severity_or_user_reference_is_bad_gateway(self):
        for field, value in (("action", ""), ("action", []), ("severity", "Low"),
                             ("user_id", 0), ("user_id", True), ("user_id", "1")):
            with self.subTest(field=field, value=value):
                self.client.records = fixtures()
                self.client.records["logs"][0][field] = value
                with self.assertRaises(ApiError) as caught:
                    self.service.activity()
                self.assertEqual(caught.exception.status, 502)


class ReportsRouteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.stub = FixtureClient()
        self.roles = {"admin-token": "Administrator", "auditor-token": "Auditor",
                      "analyst-token": "Security Analyst", "user-token": "Regular User"}

        def resolver(token):
            role = self.roles.get(token)
            return {"id": 1, "role": role, "account_status": "Active"} if role else None

        self.database = Path(self.temporary.name) / "unused-reports.db"
        self.app = create_app({
            "TESTING": True, "DATABASE": str(self.database), "AUDIT_ENABLED": False,
            "IDENTITY_RESOLVER": resolver, "SERVICE_CLIENT_FACTORY": lambda: self.stub,
        })
        self.http = self.app.test_client()

    def test_admin_and_auditor_can_access_all_six_named_endpoints(self):
        for token in ("admin-token", "auditor-token"):
            for name in REPORT_NAMES:
                with self.subTest(token=token, report=name):
                    response = self.http.get("/RitaAbouFares/reports/" + name,
                                             headers={"Authorization": "Bearer " + token})
                    self.assertEqual(response.status_code, 200)
                    self.assertIn("generated_at", response.get_json())

    def test_analysts_and_regular_users_are_denied_before_data_reads(self):
        for token in ("analyst-token", "user-token"):
            for name in REPORT_NAMES:
                with self.subTest(token=token, report=name):
                    response = self.http.get("/RitaAbouFares/reports/" + name,
                                             headers={"Authorization": "Bearer " + token})
                    self.assertEqual(response.status_code, 403)
                    self.assertEqual(response.get_json()["status"], "error")
        self.assertEqual(self.stub.calls, [])

    def test_missing_invalid_and_malformed_authentication_are_unauthorized(self):
        for header in (None, "Bearer invalid-token", "Basic example", "Bearer "):
            with self.subTest(header=header):
                headers = {} if header is None else {"Authorization": header}
                response = self.http.get("/RitaAbouFares/reports/assets", headers=headers)
                self.assertEqual(response.status_code, 401)
        self.assertEqual(self.stub.calls, [])

    def test_no_report_database_or_table_is_created(self):
        response = self.http.get("/RitaAbouFares/reports/assets",
                                 headers={"Authorization": "Bearer admin-token"})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self.database.exists())

    def test_nonexistent_vulnerability_dependency_returns_explicit_503(self):
        self.stub.failure["vulnerabilities"] = ApiError(503, "vulnerabilities dependency is not configured")
        response = self.http.get("/RitaAbouFares/reports/vulnerabilities",
                                 headers={"Authorization": "Bearer admin-token"})
        self.assertEqual(response.status_code, 503)
        self.assertIn("vulnerabilities", response.get_json()["message"])
        self.assertNotIn("total_vulnerabilities", response.get_json())

    def test_http_upstream_timeout_and_malformed_data_retain_error_status(self):
        for status in (502, 504):
            with self.subTest(status=status):
                self.stub.failure["assets"] = ApiError(status, "Test upstream error")
                response = self.http.get("/RitaAbouFares/reports/assets",
                                         headers={"Authorization": "Bearer admin-token"})
                self.assertEqual(response.status_code, status)

    def test_real_service_client_fetches_all_pages_and_forwards_callers_token(self):
        page_one = {"items": fixtures()["assets"][:2], "next": "/assets?page=2"}
        page_two = {"items": fixtures()["assets"][2:], "next": None}
        self.app.config["SERVICE_URLS"] = {"assets": "http://127.0.0.1:5999/assets"}
        with self.app.app_context(), patch("app.common.service_runtime.request_json", side_effect=[page_one, page_two]) as http:
            report = ReportsService(ServiceClient(token="example-test-token")).assets()
        self.assertEqual(report["total_assets"], 3)
        self.assertEqual(http.call_count, 2)
        self.assertEqual(http.call_args_list[0].args, ("GET", "http://127.0.0.1:5999/assets"))
        self.assertEqual(http.call_args_list[1].args, ("GET", "http://127.0.0.1:5999/assets?page=2"))
        for call in http.call_args_list:
            self.assertEqual(call.kwargs["token"], "example-test-token")


if __name__ == "__main__":
    unittest.main()

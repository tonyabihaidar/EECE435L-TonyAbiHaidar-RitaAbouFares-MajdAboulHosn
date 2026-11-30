"""Fixed-clock analytical correctness, access control and invalid upstream records."""
from copy import deepcopy
from unittest.mock import patch

import pytest

from app.common.errors import ApiError
from app.services.reports.analytics import security_analytics

NOW = "2026-11-30T12:00:00Z"


class Client:
    def __init__(self):
        self.records = {
            "incidents": [dict(id=1, severity="High", status="Resolved", asset_id=1,
                               created_at="2026-11-29T10:00:00Z", resolved_at="2026-11-29T11:00:00Z"),
                          dict(id=2, severity="Critical", status="Open", asset_id=1,
                               created_at="2026-11-30T11:00:00Z", resolved_at=None)],
            "assets": [dict(id=1, name="Lab server", criticality="Critical", asset_type="Server")],
            "vulnerabilities": [dict(id=1, severity="Critical", status="Open")],
        }

    def collection(self, name):
        return deepcopy(self.records[name])


def test_analytics_counts_trends_assets_and_mean_resolution(service_app):
    with service_app("reports").app_context(), patch("app.services.reports.service.utcnow", return_value=NOW):
        data = security_analytics(2, Client())
    assert data["daily_incidents"] == {"2026-11-29": 1, "2026-11-30": 1}
    assert data["incident_count"] == 2 and data["severity_distribution"]["Low"] == 0
    assert data["affected_assets"] == [{"asset_id": 1, "name": "Lab server", "incident_count": 2}]
    assert data["mean_resolution_seconds"] == 3600 and data["open_critical_vulnerabilities"] == 1


def test_empty_analytics_has_zero_filled_dates_and_no_invented_response_time(service_app):
    client = Client()
    client.records = {key: [] for key in client.records}
    with service_app("reports").app_context(), patch("app.services.reports.service.utcnow", return_value=NOW):
        data = security_analytics(7, client)
    assert len(data["daily_incidents"]) == 7 and sum(data["daily_incidents"].values()) == 0
    assert data["mean_resolution_seconds"] is None and data["affected_assets"] == []


@pytest.mark.parametrize("field,value", [("asset_id", True), ("created_at", "invalid"),
                                        ("resolved_at", "2026-11-28T10:00:00Z")])
def test_analytics_rejects_invalid_source_data(service_app, field, value):
    client = Client()
    client.records["incidents"][0][field] = value
    with service_app("reports").app_context(), patch("app.services.reports.service.utcnow", return_value=NOW):
        with pytest.raises(ApiError) as caught:
            security_analytics(7, client)
    assert caught.value.status == 502


@pytest.mark.parametrize("query", ["days=0", "days=91", "days=x", "days=7&days=8", "other=1", "days=999999"])
def test_analytics_rejects_bad_parameters_before_dependency_calls(service_app, query):
    response = service_app("reports").test_client().get("/RitaAbouFares/reports/analytics?" + query,
                                                       headers={"Authorization": "Bearer admin"})
    assert response.status_code == 400


def test_analytics_authorization_and_dependency_unavailability(service_app):
    class Offline:
        def collection(self, name):
            raise ApiError(503, "incidents unavailable")
    client = service_app("reports", SERVICE_CLIENT_FACTORY=Offline).test_client()
    path = "/RitaAbouFares/reports/analytics"
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer analyst"}).status_code == 403
    assert client.get(path, headers={"Authorization": "Bearer auditor"}).status_code == 503

"""Real response counters, histogram observations and bounded metric labels."""
import pytest


@pytest.mark.parametrize("service", ["threats", "audit", "reports"])
def test_metrics_record_statuses_without_credentials_or_record_identifiers(service_app, service):
    client = service_app(service).test_client()
    client.get("/unknown/private-resource-12345", headers={"Authorization": "Bearer do-not-log-this"})
    response = client.get("/metrics")
    assert response.status_code == 200
    assert 'status="404"' in response.text and 'route="unmatched"' in response.text
    assert "security_http_request_duration_seconds_bucket" in response.text
    assert "do-not-log-this" not in response.text and "private-resource" not in response.text
    assert 'route="/metrics"' not in client.get("/metrics").text

"""The same error contract must hold on each Rita-owned service."""
import pytest

from app.common.errors import ApiError


@pytest.mark.parametrize("service", ["threats", "audit", "reports"])
def test_safe_unexpected_error_and_dependency_failure(service_app, service, caplog):
    app = service_app(service)

    @app.get("/test-unexpected")
    def unexpected():
        raise RuntimeError("private database path and credential")

    @app.get("/test-unavailable")
    def unavailable():
        raise ApiError(503, "Required service unavailable")

    client = app.test_client()
    response = client.get("/test-unexpected")
    assert response.status_code == 500
    assert response.json == {"status": "error", "message": "Internal server error"}
    assert "private" not in response.text
    assert "RuntimeError" in caplog.text
    assert client.get("/test-unavailable").status_code == 503

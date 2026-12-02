"""Feed boundaries, normalization, retry safety and failure behaviour."""
from unittest.mock import patch

import pytest

from app.common.errors import ApiError
from app.services.threats.feed import import_feed

BASE = "/RitaAbouFares/threats"
AUTH = {"Authorization": "Bearer admin"}


def item(**updates):
    result = dict(type="domain", value="FEED.Example.", severity="high", description="Mock feed indicator")
    result.update(updates)
    return result


def test_feed_import_normalizes_attributes_and_retry_preserves_original(service_app):
    app = service_app("threats", THREAT_FEED_URL="http://feed/indicators", THREAT_FEED_SOURCE="Local mock feed")
    with patch("app.services.threats.feed.request_json", return_value={"indicators": [item()]}):
        client = app.test_client()
        first = client.post(BASE + "/feed/import", json={}, headers=AUTH)
        assert first.status_code == 200 and first.json["imported"] == 1
        second = client.post(BASE + "/feed/import", json={}, headers=AUTH)
        assert second.json["duplicates"] == 1 and second.json["imported"] == 0
    saved = client.get(BASE, headers=AUTH).json["items"][0]
    assert saved["threat_value"] == "feed.example" and saved["severity"] == "High"
    assert saved["source"] == "Local mock feed"


@pytest.mark.parametrize("data", [None, [], {}, {"indicators": "bad"},
    {"indicators": [item(), item(value="https://unsafe.example")]},
    {"indicators": [item(severity=[])]}, {"indicators": [item(extra="untrusted")]},
    {"indicators": [item()] * 1001}])
def test_invalid_feed_is_rejected_before_writes(service_app, data):
    app = service_app("threats", THREAT_FEED_URL="http://feed/indicators")
    with patch("app.services.threats.feed.request_json", return_value=data):
        response = app.test_client().post(BASE + "/feed/import", json={}, headers=AUTH)
    assert response.status_code == 502
    assert app.test_client().get(BASE, headers=AUTH).json["pagination"]["total"] == 0


@pytest.mark.parametrize("status", [503, 504, 502])
def test_feed_dependency_errors_remain_explicit(service_app, status):
    app = service_app("threats", THREAT_FEED_URL="http://feed/indicators")
    with app.app_context(), patch("app.services.threats.feed.request_json", side_effect=ApiError(status, "Feed failure")):
        with pytest.raises(ApiError) as caught:
            import_feed()
    assert caught.value.status == status


def test_no_feed_configuration_or_request_controlled_url(service_app):
    client = service_app("threats", THREAT_FEED_URL="").test_client()
    assert client.post(BASE + "/feed/import", json={}, headers=AUTH).status_code == 503
    assert client.post(BASE + "/feed/import", json={"url": "http://arbitrary"}, headers=AUTH).status_code == 400
    assert client.post(BASE + "/feed/import", json={}).status_code == 401
    assert client.post(BASE + "/feed/import", json={}, headers={"Authorization": "Bearer analyst"}).status_code == 403

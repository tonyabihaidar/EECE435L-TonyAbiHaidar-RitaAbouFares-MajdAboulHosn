"""Asset read cache: TTL/LRU behaviour, hits/misses and invalidation."""
import pytest

from app.services.assets.cache import TTLCache

PREFIX = "/TonyAbiHaidar/assets"
ADMIN = {"Authorization": "Bearer admin"}


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_hit_miss_and_stats():
    cache = TTLCache(ttl=10, max_entries=5, clock=FakeClock())
    assert cache.get("k") == (False, None)
    cache.set("k", [1])
    assert cache.get("k") == (True, [1])
    stats = cache.stats()
    assert (stats["hits"], stats["misses"], stats["entries"], stats["hit_ratio"]) == (1, 1, 1, 0.5)


def test_entries_expire_after_ttl():
    clock = FakeClock()
    cache = TTLCache(ttl=10, clock=clock)
    cache.set("k", "v")
    clock.now = 9.999
    assert cache.get("k")[0] is True
    clock.now = 10.0
    assert cache.get("k") == (False, None)
    assert cache.stats()["entries"] == 0


def test_least_recently_used_entry_is_evicted():
    cache = TTLCache(ttl=60, max_entries=2, clock=FakeClock())
    cache.set("a", 1)
    cache.set("b", 2)
    cache.get("a")          # "a" becomes most recently used
    cache.set("c", 3)       # evicts "b"
    assert cache.get("b")[0] is False and cache.get("a")[0] is True
    assert cache.stats()["evictions"] == 1


@pytest.mark.parametrize("ttl, size", [(0, 5), (-1, 5), (10, 0)])
def test_invalid_configuration_is_rejected(ttl, size):
    with pytest.raises(ValueError):
        TTLCache(ttl=ttl, max_entries=size)


def test_x_cache_header_miss_then_hit(client, create_asset):
    asset = create_asset()
    first = client.get(f"{PREFIX}/{asset['id']}", headers=ADMIN)
    second = client.get(f"{PREFIX}/{asset['id']}", headers=ADMIN)
    assert (first.headers["X-Cache"], second.headers["X-Cache"]) == ("MISS", "HIT")
    assert first.get_json() == second.get_json()
    assert second.headers["Server-Timing"].startswith("app;dur=")


@pytest.mark.parametrize("method, path, body", [
    ("put", "/{id}", {"criticality": "Critical"}),
    ("delete", "/{id}", None),
    ("post", "", "new"),
])
def test_writes_invalidate_cached_reads(client, create_asset, asset_payload, method, path, body):
    asset = create_asset()
    client.get(PREFIX, headers=ADMIN)
    assert client.get(PREFIX, headers=ADMIN).headers["X-Cache"] == "HIT"
    payload = asset_payload(name="web-02", ip_address="10.0.0.20") if body == "new" else body
    response = getattr(client, method)(PREFIX + path.format(id=asset["id"]), headers=ADMIN, json=payload)
    assert response.status_code in (200, 201)
    after = client.get(PREFIX, headers=ADMIN)
    assert after.headers["X-Cache"] == "MISS"
    if method == "put":
        assert after.get_json()[0]["criticality"] == "Critical"
    if method == "delete":
        assert after.get_json() == []
    if method == "post":
        assert len(after.get_json()) == 2


def test_failed_write_does_not_invalidate(client, create_asset):
    asset = create_asset()
    client.get(PREFIX, headers=ADMIN)
    assert client.put(f"{PREFIX}/{asset['id']}", headers=ADMIN, json={"status": "Gone"}).status_code == 400
    assert client.get(PREFIX, headers=ADMIN).headers["X-Cache"] == "HIT"


def test_not_found_is_never_cached(client, create_asset):
    assert client.get(f"{PREFIX}/1", headers=ADMIN).status_code == 404
    create_asset()
    assert client.get(f"{PREFIX}/1", headers=ADMIN).status_code == 200


def test_search_results_are_cached_per_normalized_filter(client, create_asset):
    create_asset()
    a = client.get(PREFIX + "/search?ip_address=10.0.0.10", headers=ADMIN)
    b = client.get(PREFIX + "/search?ip_address=10.0.0.10", headers=ADMIN)
    c = client.get(PREFIX + "/search?criticality=High", headers=ADMIN)
    assert [a.headers["X-Cache"], b.headers["X-Cache"], c.headers["X-Cache"]] == ["MISS", "HIT", "MISS"]


def test_role_checks_still_apply_on_cache_hits(client, create_asset):
    asset = create_asset()
    client.get(f"{PREFIX}/{asset['id']}", headers=ADMIN)
    assert client.get(f"{PREFIX}/{asset['id']}", headers={"Authorization": "Bearer regular"}).status_code == 403
    assert client.get(f"{PREFIX}/{asset['id']}").status_code == 401


def test_stats_and_clear_endpoints(client, create_asset):
    create_asset()
    client.get(PREFIX, headers=ADMIN)
    client.get(PREFIX, headers=ADMIN)
    stats = client.get(PREFIX + "/cache/stats", headers=ADMIN).get_json()
    assert stats["enabled"] is True and stats["hits"] == 1 and stats["misses"] == 1
    cleared = client.post(PREFIX + "/cache/clear", headers=ADMIN).get_json()
    assert cleared["removed_entries"] == 1
    assert client.get(PREFIX + "/cache/stats", headers={"Authorization": "Bearer auditor"}).status_code == 403


def test_disabled_cache_bypasses(make_app):
    client = make_app(ASSET_CACHE_ENABLED=False).test_client()
    assert client.get(PREFIX, headers=ADMIN).headers["X-Cache"] == "BYPASS"
    assert client.get(PREFIX + "/cache/stats", headers=ADMIN).get_json() == {"enabled": False}
    assert client.post(PREFIX + "/cache/clear", headers=ADMIN).status_code == 409

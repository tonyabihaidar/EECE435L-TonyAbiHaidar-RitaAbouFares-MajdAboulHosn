"""In-process read cache for asset data (Sprint 2 enhancement).

Asset inventory is read far more often than it changes (incident creation,
vulnerability records and analysts all look assets up). Reads of the asset
list, single assets and searches are served from a bounded TTL + LRU cache:

* ``ASSET_CACHE_ENABLED`` (default ``true``) turns the cache on/off.
* ``ASSET_CACHE_TTL`` (seconds, default 60) bounds staleness.
* ``ASSET_CACHE_MAX_ENTRIES`` (default 256) bounds memory; least recently
  used entries are evicted first.

Every successful create, update or delete clears the cache, so a client of
this instance never reads data older than its own last write.
"""
import os
import threading
import time
from collections import OrderedDict


class TTLCache:
    """Thread-safe TTL cache with LRU eviction and hit/miss counters.

    :param ttl: Seconds an entry stays valid.
    :param max_entries: Maximum number of entries kept.
    :param clock: Monotonic clock; injectable for tests.
    """

    def __init__(self, ttl=60.0, max_entries=256, clock=time.monotonic):
        if ttl <= 0 or max_entries < 1:
            raise ValueError("ASSET_CACHE_TTL must be > 0 and ASSET_CACHE_MAX_ENTRIES >= 1")
        self.ttl, self.max_entries, self.clock = float(ttl), int(max_entries), clock
        self._data = OrderedDict()
        self._lock = threading.Lock()
        self.hits = self.misses = self.invalidations = self.evictions = 0

    def get(self, key):
        """Return ``(True, value)`` on a fresh hit, else ``(False, None)``."""
        now = self.clock()
        with self._lock:
            entry = self._data.get(key)
            if entry is not None and entry[0] > now:
                self._data.move_to_end(key)
                self.hits += 1
                return True, entry[1]
            if entry is not None:
                del self._data[key]  # Expired.
            self.misses += 1
            return False, None

    def set(self, key, value):
        with self._lock:
            self._data[key] = (self.clock() + self.ttl, value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
                self.evictions += 1

    def clear(self):
        """Drop every entry (called after any asset write)."""
        with self._lock:
            removed = len(self._data)
            self._data.clear()
            self.invalidations += 1
            return removed

    def stats(self):
        with self._lock:
            lookups = self.hits + self.misses
            return {"enabled": True, "entries": len(self._data), "max_entries": self.max_entries,
                    "ttl_seconds": self.ttl, "hits": self.hits, "misses": self.misses,
                    "hit_ratio": round(self.hits / lookups, 4) if lookups else 0.0,
                    "invalidations": self.invalidations, "evictions": self.evictions}


def _setting(app, name, default):
    if name not in app.config:
        app.config[name] = os.getenv(name, default)
    return app.config[name]


def install_asset_cache(app):
    """Create the cache for the assets app (or ``None`` when disabled)."""
    enabled = _setting(app, "ASSET_CACHE_ENABLED", "true")
    enabled = enabled if isinstance(enabled, bool) else str(enabled).strip().lower() != "false"
    cache = None
    if enabled:
        cache = TTLCache(float(_setting(app, "ASSET_CACHE_TTL", "60")),
                         int(_setting(app, "ASSET_CACHE_MAX_ENTRIES", "256")))
    app.extensions["asset_cache"] = cache
    return cache

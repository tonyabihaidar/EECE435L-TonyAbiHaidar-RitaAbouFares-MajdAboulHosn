"""Rate limiting for the public authentication endpoints (Sprint 2 enhancement).

``POST /login``, ``POST /login/mfa`` and ``POST /register`` are protected by a
sliding-window limiter keyed by endpoint and client IP. Every attempt counts,
successful or not, so password and TOTP guessing are throttled as well as
account-creation floods.

Limits are configured as ``<requests>/<seconds>``::

    LOGIN_RATE_LIMIT=5/60       # also applied to /login/mfa
    REGISTER_RATE_LIMIT=3/60
    RATE_LIMIT_ENABLED=true

Allowed responses carry ``X-RateLimit-Limit`` and ``X-RateLimit-Remaining``;
rejected ones are HTTP 429 with the standard JSON error body and a
``Retry-After`` header (seconds until the oldest counted request expires).
"""
import math
import os
import re
import threading
import time
from collections import OrderedDict, deque

from flask import current_app, g, jsonify, request

from app.common.service_runtime import audit_event

LIMIT_FORMAT = re.compile(r"\s*([0-9]{1,6})\s*/\s*([0-9]{1,6})\s*")
DEFAULTS = {"LOGIN_RATE_LIMIT": "5/60", "REGISTER_RATE_LIMIT": "3/60"}
PROTECTED = {"users.login": "LOGIN_RATE_LIMIT", "users.login_mfa": "LOGIN_RATE_LIMIT",
             "users.register": "REGISTER_RATE_LIMIT"}
MAX_TRACKED_CLIENTS = 10_000


def parse_limit(value):
    """Parse ``"5/60"`` into ``(5, 60)``.

    :raises ValueError: If the format is wrong or either number is zero.
    """
    match = LIMIT_FORMAT.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"Rate limit must look like <requests>/<seconds>, got {value!r}")
    limit, window = int(match.group(1)), int(match.group(2))
    if limit < 1 or window < 1:
        raise ValueError("Rate limit requests and seconds must both be at least 1")
    return limit, window


class SlidingWindowLimiter:
    """Thread-safe in-memory sliding-window counter.

    :param limit: Requests allowed per window.
    :param window: Window length in seconds.
    :param clock: Monotonic clock; injectable for tests.
    :param max_keys: Upper bound on tracked clients (oldest evicted first),
        so a flood of spoofed source addresses cannot exhaust memory.
    """

    def __init__(self, limit, window, clock=time.monotonic, max_keys=MAX_TRACKED_CLIENTS):
        self.limit, self.window, self.clock, self.max_keys = limit, window, clock, max_keys
        self._hits = OrderedDict()
        self._lock = threading.Lock()

    def hit(self, key):
        """Record an attempt for ``key``.

        :returns: ``(allowed, remaining, retry_after_seconds)``.
        :rtype: tuple[bool, int, int]
        """
        now = self.clock()
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                hits = self._hits[key] = deque()
                while len(self._hits) > self.max_keys:
                    self._hits.popitem(last=False)
            self._hits.move_to_end(key)
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                retry_after = max(1, math.ceil(hits[0] + self.window - now))
                return False, 0, retry_after
            hits.append(now)
            return True, self.limit - len(hits), 0

    def reset(self):
        with self._lock:
            self._hits.clear()


def _setting(app, name, default):
    if name not in app.config:
        app.config[name] = os.getenv(name, default)
    return app.config[name]


def install_rate_limits(app, clock=time.monotonic):
    """Attach the limiter to the identity app. Invalid limits fail at startup."""
    enabled = _setting(app, "RATE_LIMIT_ENABLED", "true")
    enabled = enabled if isinstance(enabled, bool) else str(enabled).strip().lower() != "false"
    limiters = {}
    for setting in set(PROTECTED.values()):
        limit, window = parse_limit(_setting(app, setting, DEFAULTS[setting]))
        limiters[setting] = SlidingWindowLimiter(limit, window, clock=clock)
    app.extensions["tony_rate_limits"] = limiters

    @app.before_request
    def enforce_rate_limit():
        setting = PROTECTED.get(request.endpoint or "")
        if not enabled or setting is None or request.method != "POST":
            return None
        limiter = limiters[setting]
        client = request.remote_addr or "unknown"
        allowed, remaining, retry_after = limiter.hit((request.endpoint, client))
        g.rate_limit = (limiter.limit, remaining)
        if allowed:
            return None
        audit_event("RATE_LIMIT_EXCEEDED", f"Rate limit exceeded on {request.endpoint}",
                    related_service="users", severity="Warning")
        response = jsonify(status="error",
                           message=f"Too many requests; retry after {retry_after} seconds")
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response

    @app.after_request
    def rate_limit_headers(response):
        state = getattr(g, "rate_limit", None)
        if state is not None:
            response.headers["X-RateLimit-Limit"] = str(state[0])
            response.headers["X-RateLimit-Remaining"] = str(state[1])
        return response

    return limiters


def limiter_for(setting, app=None):
    """Return the configured limiter (used by tests and diagnostics)."""
    return (app or current_app).extensions["tony_rate_limits"][setting]

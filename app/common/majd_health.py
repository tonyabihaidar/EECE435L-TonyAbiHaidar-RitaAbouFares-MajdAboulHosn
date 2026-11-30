"""Health and readiness checks for Majd Aboul Hosn's services (Sprint 2 enhancement).

GET <prefix>/health   liveness: the process answers. No login, no dependencies,
                      always 200 while the service runs.
GET <prefix>/ready    readiness: can this instance serve real requests now?
                      200 {"status": "ready"} or 503 {"status": "not_ready"},
                      with one entry per check.

Each check is "critical" (the service cannot do its job without it, so a
failure makes the instance not ready) or not (the service still works in a
reduced way, e.g. audit events wait in the local outbox, so a failure only
marks the instance "degraded").

Probes send no credentials and the response never contains URLs, tokens or
exception text, so the endpoints are safe to leave unauthenticated for load
balancers, Docker health checks and operators.
"""
from concurrent.futures import ThreadPoolExecutor
import os
import sqlite3
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from flask import current_app, jsonify

VERSION = '2.0.0'
STARTED = time.monotonic()
SKIP = object()  # a check reader returns this when the dependency is switched off


def identity_url(app):
    return app.config.get('IDENTITY_URL')


def audit_url(app):
    """Audit is optional: events wait in the local outbox while it is down."""
    return app.config.get('AUDIT_URL') if app.config.get('AUDIT_ENABLED', True) else SKIP


def recipient_lookup_url(app):
    return app.config.get('NOTIFICATION_IDENTITY_URL')


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def probe_http(url, timeout):
    """'up' if the dependency answers HTTP below 500 (401/404 still prove it is running)."""
    if not url:
        return 'down', 'not configured'
    try:
        parts = urlsplit(url)
        if parts.scheme not in ('http', 'https') or not parts.hostname:
            return 'down', 'not configured correctly'
        with build_opener(_NoRedirect()).open(Request(url, method='GET'), timeout=timeout) as response:
            code = response.status
    except HTTPError as exc:
        code = exc.code
    except (URLError, TimeoutError, OSError, ValueError):
        return 'down', 'unreachable'
    return ('up', f'HTTP {code}') if code < 500 else ('down', f'HTTP {code}')


def probe_database(path, tables):
    if not os.path.isfile(path):
        return 'down', 'database file missing'
    try:
        db = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=1)
        try:
            present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            db.close()
    except sqlite3.Error:
        return 'down', 'database unreadable'
    missing = sorted(set(tables) - present)
    return ('down', 'missing tables: ' + ', '.join(missing)) if missing else ('up', f'{len(tables)} tables present')


def install_majd_health(app, prefix, tables, http_checks, required_settings=()):
    """Register <prefix>/health and <prefix>/ready.

    http_checks: list of (name, config-reader, critical) where config-reader(app) returns a URL.
    required_settings: config keys that must be non-empty (only their presence is reported).
    """

    @app.get(prefix + '/health', endpoint='majd_health')
    def health():
        return jsonify(status='ok', service=app.config['SERVICE_NAME'], version=VERSION,
                       uptime_seconds=round(time.monotonic() - STARTED, 1))

    @app.get(prefix + '/ready', endpoint='majd_ready')
    def ready():
        config = current_app.config
        timeout = float(config.get('READINESS_TIMEOUT', 1.0))
        checks = {}

        def timed(name, critical, probe, *args):
            start = time.perf_counter()
            state, detail = probe(*args)
            return name, dict(status=state, critical=critical, detail=detail,
                              latency_ms=round((time.perf_counter() - start) * 1000, 1))

        jobs = [('database', True, probe_database, config['DATABASE'], tables)]
        for name, reader, critical in http_checks:
            url = reader(app)
            if url is not SKIP:
                jobs.append((name, critical, probe_http, url, timeout))
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            for name, result in pool.map(lambda job: timed(*job), jobs):
                checks[name] = result
        for key in required_settings:
            configured = bool(config.get(key))
            checks['setting:' + key] = dict(status='up' if configured else 'down', critical=True,
                                            detail='configured' if configured else 'not configured')
        breakers = config.get('MAJD_BREAKER_STATES')
        if callable(breakers):
            for name, state in breakers().items():
                checks['breaker:' + name] = dict(status='down' if state == 'open' else 'up', critical=False,
                                                 detail=state)

        failing = sorted(name for name, check in checks.items() if check['status'] == 'down' and check['critical'])
        degraded = sorted(name for name, check in checks.items() if check['status'] == 'down' and not check['critical'])
        body = dict(service=config['SERVICE_NAME'], version=VERSION, checks=checks)
        if failing:
            body.update(status='not_ready', message='Not ready: ' + ', '.join(failing) + ' unavailable')
            return jsonify(body), 503
        body.update(status='degraded' if degraded else 'ready',
                    message=('Ready with reduced function: ' + ', '.join(degraded) + ' unavailable')
                    if degraded else 'All checks passed')
        return jsonify(body), 200

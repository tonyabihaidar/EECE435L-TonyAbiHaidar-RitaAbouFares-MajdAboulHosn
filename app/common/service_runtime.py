"""Shared HTTP, validation, and durable audit delivery for Rita's services.

The identity service owns sessions. Other processes validate them over HTTP;
they never read users/sessions tables. Test injection is configuration-only.
"""
from datetime import datetime, timezone
from contextlib import contextmanager
from functools import wraps
import hmac
import http.client
import json
import math
import os
import re
from pathlib import Path
import socket
import sqlite3
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from uuid import uuid4

import click
from dotenv import load_dotenv
from flask import Flask, current_app, g, has_request_context, jsonify, request
from werkzeug.exceptions import HTTPException

from app.common.errors import ApiError
from app.database.connection import close_db, get_db

ROOT = Path(__file__).resolve().parents[2]
ROLES = {"Administrator", "Security Analyst", "Regular User", "Auditor"}


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_timestamp(value, field="timestamp"):
    value = text(value, field, max_length=64)
    # Require a complete timestamp and an explicit timezone, never local time.
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value) is None:
        raise ApiError(400, f"{field} must be an RFC 3339 timestamp with timezone")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ApiError(400, f"Invalid {field}") from None
    if result.tzinfo is None or result.utcoffset() is None:
        raise ApiError(400, f"{field} requires a timezone offset")
    try:
        return result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ApiError(400, f"{field} is outside the supported UTC range") from None


def text(value, field, max_length=2000):
    if not isinstance(value, str) or not value.strip():
        raise ApiError(400, f"{field} must be a non-empty string")
    value = value.strip()
    if len(value) > max_length or "\x00" in value:
        raise ApiError(400, f"{field} must contain at most {max_length} characters and no NUL")
    return value


def positive_id(value, field="id"):
    if type(value) is not int or not 1 <= value <= (1 << 63) - 1:
        raise ApiError(400, f"{field} must be a positive signed 64-bit integer")
    return value


def json_object(data, allowed=None, required=()):
    if not isinstance(data, dict):
        raise ApiError(400, "JSON object required")
    if allowed is not None and set(data) - set(allowed):
        raise ApiError(400, "Unknown fields: " + ", ".join(sorted(set(data) - set(allowed))))
    missing = set(required) - set(data)
    if missing:
        raise ApiError(400, "Missing required fields: " + ", ".join(sorted(missing)))
    return data


def configuration(service):
    load_dotenv(ROOT / ".env", override=False)
    return {
        "SERVICE_NAME": service,
        "DATABASE": os.getenv(f"{service.upper()}_DATABASE", str(ROOT / "instance" / "security.db")),
        "IDENTITY_URL": os.getenv("IDENTITY_URL", "http://127.0.0.1:5000/RitaAbouFares/identity"),
        "AUDIT_URL": os.getenv("AUDIT_URL", "http://127.0.0.1:5002/RitaAbouFares/internal/logs"),
        "AUDIT_INGEST_TOKEN": os.getenv("AUDIT_INGEST_TOKEN", ""),
        "AUDIT_OUTBOX": os.getenv(f"{service.upper()}_AUDIT_OUTBOX", str(ROOT / "instance" / f"rita-{service}-outbox.db")),
        "AUDIT_ENABLED": os.getenv("AUDIT_ENABLED", "true").lower() != "false",
        "HTTP_TIMEOUT": float(os.getenv("HTTP_TIMEOUT", "2")),
        "HTTP_MAX_BYTES": 8 * 1024 * 1024,
        "THREAT_FEED_URL": os.getenv("THREAT_FEED_URL", ""),
        "THREAT_FEED_SOURCE": os.getenv("THREAT_FEED_SOURCE", "Configured threat feed"),
        "NOTIFICATIONS_ENABLED": os.getenv("NOTIFICATIONS_ENABLED", "false").lower() == "true",
        "NOTIFICATION_INGEST_TOKEN": os.getenv("NOTIFICATION_INGEST_TOKEN", ""),
        "NOTIFICATION_IDENTITY_TOKEN": os.getenv("NOTIFICATION_IDENTITY_TOKEN", ""),
        "NOTIFICATION_IDENTITY_URL": os.getenv("NOTIFICATION_IDENTITY_URL", "http://127.0.0.1:5000/MajdAboulHosn/internal"),
        "NOTIFICATION_EVENTS_URL": os.getenv("NOTIFICATION_EVENTS_URL", "http://127.0.0.1:5005/MajdAboulHosn/internal/notification-events"),
        "NOTIFICATION_OUTBOX": os.getenv(f"{service.upper()}_NOTIFICATION_OUTBOX", str(ROOT / "instance" / f"majd-{service}-notifications.db")),
        "SERVICE_URLS": {
            "users": os.getenv("USERS_API_URL", "http://127.0.0.1:5000/TonyAbiHaidar/users"),
            "assets": os.getenv("ASSETS_API_URL", "http://127.0.0.1:5007/TonyAbiHaidar/assets"),
            "incidents": os.getenv("INCIDENTS_API_URL", "http://127.0.0.1:5008/TonyAbiHaidar/incidents"),
            "threats": os.getenv("THREATS_API_URL", "http://127.0.0.1:5001/RitaAbouFares/threats"),
            "logs": os.getenv("LOGS_API_URL", "http://127.0.0.1:5002/RitaAbouFares/logs"),
            "vulnerabilities": os.getenv("VULNERABILITIES_API_URL", ""),
        },
    }


def install_errors(app):
    @app.errorhandler(ApiError)
    def api_error(exc):
        return jsonify(status="error", message=exc.message), exc.status

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return jsonify(status="error", message=exc.description), exc.code

    @app.errorhandler(sqlite3.Error)
    def database_error(exc):
        # Never expose SQL, filesystem paths, or database records to callers.
        app.logger.error("Database operation failed (%s)", type(exc).__name__)
        return jsonify(status="error", message="Database unavailable; initialize the service database and retry"), 503


    @app.errorhandler(Exception)
    def unexpected_error(exc):
        # Keep diagnostics on the server. Response never contains exception text.
        app.logger.error("Unexpected request failure (%s)", type(exc).__name__, exc_info=True)
        return jsonify(status="error", message="Internal server error"), 500


def new_app(service, test_config=None):
    app = Flask(f"rita_{service}")
    app.config.update(configuration(service), MAX_CONTENT_LENGTH=1024 * 1024)
    if test_config:
        app.config.update(test_config)
        # Tests opt in explicitly, never emit events to a developer's live services.
        if test_config.get("TESTING") and "NOTIFICATIONS_ENABLED" not in test_config:
            app.config["NOTIFICATIONS_ENABLED"] = False
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    install_errors(app)
    if service in {"threats", "audit", "reports"}:
        from app.common.monitoring import install_monitoring
        install_monitoring(app)
    install_audit_cli(app)
    from app.common.notification_delivery import install_notification_delivery
    install_notification_delivery(app)

    @app.after_request
    def audit_delivery_header(response):
        if getattr(g, "audit_delivery", None):
            response.headers["X-Audit-Delivery"] = g.audit_delivery
        return response
    return app


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward bearer/service credentials to a redirect.


def request_json(method, url, *, token=None, payload=None, headers=None, service="dependency", max_bytes=None):
    try:
        parsed = urlsplit(url)
        parsed.port  # Validate a configured port before opening a connection.
    except (ValueError, TypeError):
        raise ApiError(503, f"{service} dependency URL is not configured correctly") from None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ApiError(503, f"{service} dependency URL is not configured correctly")
    outgoing = {"Accept": "application/json", **(headers or {})}
    if token:
        outgoing["Authorization"] = "Bearer " + token
    body = None
    if payload is not None:
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        outgoing["Content-Type"] = "application/json"
    req = Request(url, data=body, headers=outgoing, method=method)
    timeout = current_app.config["HTTP_TIMEOUT"]
    if not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
        raise ApiError(503, "HTTP_TIMEOUT must be greater than zero and at most 30 seconds")
    try:
        with build_opener(_NoRedirect()).open(req, timeout=timeout) as response:
            limit = max_bytes if max_bytes is not None else current_app.config.get("HTTP_MAX_BYTES", 8 * 1024 * 1024)
            raw = response.read(limit + 1)
            if len(raw) > limit:
                raise ApiError(502, f"{service} response exceeds the configured size limit")
            return json.loads(raw)
    except HTTPError as exc:
        if exc.code in {401, 403}:
            raise ApiError(exc.code, f"{service} rejected authentication or permission") from None
        if exc.code == 404:
            raise ApiError(404, f"{service} resource not found") from None
        raise ApiError(502, f"{service} returned HTTP {exc.code}") from None
    except (socket.timeout, TimeoutError):
        raise ApiError(504, f"{service} dependency timed out") from None
    except URLError as exc:
        status = 504 if isinstance(exc.reason, (socket.timeout, TimeoutError)) else 503
        raise ApiError(status, f"{service} dependency unavailable") from None
    except (json.JSONDecodeError, UnicodeError):
        raise ApiError(502, f"{service} returned invalid JSON") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise ApiError(503, f"{service} connection failed") from None


def bearer_token():
    value = request.headers.get("Authorization", "")
    scheme, separator, token = value.partition(" ")
    if scheme.lower() != "bearer" or not separator or not token.strip():
        raise ApiError(401, "Valid Bearer authentication required")
    return token.strip()


class ServiceClient:
    """HTTP only. Bare arrays or {items, next} envelopes are supported."""
    def __init__(self, token=None):
        self.token = token if token is not None else (bearer_token() if has_request_context() else None)

    def user(self, user_id):
        """Return the identity service's id/role/account_status record, or None if absent."""
        url = current_app.config["IDENTITY_URL"].rstrip("/") + "/users/" + str(user_id)
        try:
            result = request_json("GET", url, token=self.token, service="identity")
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(result, dict) or type(result.get("id")) is not int or result["id"] != user_id:
            raise ApiError(502, "Identity service returned an invalid user lookup")
        return result

    def user_exists(self, user_id):
        return self.user(user_id) is not None

    def asset(self, asset_id):
        """Look up an asset through the assets service's trusted internal route.

        Incident reporters are often Regular Users, who may not read /assets/{id},
        so this uses the shared service credential instead of the caller's token.
        """
        base = current_app.config["SERVICE_URLS"].get("assets")
        secret = current_app.config.get("AUDIT_INGEST_TOKEN", "")
        if not base:
            raise ApiError(503, "assets dependency is not configured")
        if not secret:
            raise ApiError(503, "Service credential is not configured")
        url = base.rstrip("/") + "/internal/" + str(asset_id)
        try:
            result = request_json("GET", url, headers={"X-Service-Token": secret}, service="assets")
        except ApiError as exc:
            if exc.status == 404:
                return None
            if exc.status in {401, 403}:
                raise ApiError(502, "assets service rejected the service credential") from None
            raise
        if not isinstance(result, dict) or type(result.get("id")) is not int or result["id"] != asset_id:
            raise ApiError(502, "Assets service returned an invalid asset lookup")
        return result

    def collection(self, service):
        url = current_app.config["SERVICE_URLS"].get(service)
        if not url:
            raise ApiError(503, f"{service} dependency is not configured")
        try:
            root = urlsplit(url)
        except ValueError:
            raise ApiError(503, f"{service} dependency URL is not configured correctly") from None
        records, visited = [], set()
        for _ in range(1000):
            if url in visited:
                raise ApiError(502, f"{service} pagination contains a cycle")
            visited.add(url)
            try:
                data = request_json("GET", url, token=self.token, service=service)
            except ApiError as exc:
                if exc.status == 404:
                    raise ApiError(503, f"{service} API endpoint is unavailable") from None
                raise
            if isinstance(data, list):
                items, next_url = data, None
            elif isinstance(data, dict) and isinstance(data.get("items"), list) and "next" in data:
                items, next_url = data["items"], data["next"]
            else:
                raise ApiError(502, f"{service} returned an unsupported collection format")
            if any(not isinstance(item, dict) for item in items):
                raise ApiError(502, f"{service} returned invalid records")
            records.extend(items)
            if next_url is None:
                return records
            if not isinstance(next_url, str) or not next_url:
                raise ApiError(502, f"{service} returned invalid pagination")
            try:
                next_url = urljoin(url, next_url)
                parts = urlsplit(next_url)
                parts.port
            except ValueError:
                raise ApiError(502, f"{service} returned invalid pagination") from None
            if (parts.scheme, parts.netloc, parts.path) != (root.scheme, root.netloc, root.path) or parts.fragment:
                raise ApiError(502, f"{service} pagination leaves its configured collection")
            url = next_url
        raise ApiError(502, f"{service} pagination exceeded 1000 pages; report is incomplete")


def require_roles(*roles):
    def decorate(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                token = bearer_token()
                resolver = current_app.config.get("IDENTITY_RESOLVER")
                identity = resolver(token) if resolver else request_json(
                    "GET", current_app.config["IDENTITY_URL"], token=token, service="identity")
                if identity is None:
                    raise ApiError(401, "Invalid or expired token")
                if not isinstance(identity, dict) or type(identity.get("id")) is not int or identity["id"] < 1 or not isinstance(identity.get("role"), str) or identity["role"] not in ROLES:
                    raise ApiError(502, "Identity service returned an invalid identity")
                if identity.get("account_status", "Active") != "Active":
                    raise ApiError(401, "Account is not active")
                g.current_user = identity
                if identity["role"] not in roles:
                    raise ApiError(403, "Insufficient permissions")
            except ApiError as exc:
                if exc.status in {401, 403}:
                    route = request.url_rule.rule if request.url_rule else "protected endpoint"
                    audit_event("ACCESS_DENIED", f"Denied {request.method} {route}", severity="Warning")
                    g.access_denied_audited = True
                raise
            return fn(*args, **kwargs)
        return wrapper
    return decorate


def require_service_token(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        expected = current_app.config.get("AUDIT_INGEST_TOKEN", "")
        supplied = request.headers.get("X-Service-Token", "")
        if not isinstance(expected, str) or not expected:
            raise ApiError(503, "Trusted event ingestion is not configured")
        if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            raise ApiError(401, "Invalid service authentication")
        return fn(*args, **kwargs)
    return wrapper


def pagination_values():
    def number(name, default, maximum):
        value = request.args.get(name, str(default))
        if len(value) > len(str(maximum)) or not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= maximum:
            raise ApiError(400, f"{name} must be an integer between 1 and {maximum}")
        return int(value)
    page = number("page", 1, 1_000_000)
    size = number("page_size", 100, 500)
    return page, size


def paginate(rows, total=None):
    """Keep the Sprint I envelope; a supplied total means rows are SQL-paged."""
    page, size = pagination_values()
    bounded = total is not None
    total = len(rows) if total is None else total
    next_url = None
    if page * size < total:
        args = request.args.to_dict()
        args.update(page=page + 1, page_size=size)
        next_url = request.path + "?" + urlencode(args)
    return {"items": rows if bounded else rows[(page - 1) * size:page * size],
            "pagination": {"page": page, "page_size": size, "total": total, "pages": math.ceil(total / size)},
            "next": next_url}


@contextmanager
def _outbox():
    path = Path(current_app.config["AUDIT_OUTBOX"])
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=2)
    try:
        db.execute("CREATE TABLE IF NOT EXISTS pending_events(event_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _deliver(event):
    secret = current_app.config.get("AUDIT_INGEST_TOKEN", "")
    if not secret:
        raise ApiError(503, "Audit service credential is not configured")
    request_json("POST", current_app.config["AUDIT_URL"], payload=event,
                 headers={"X-Service-Token": secret}, service="audit")
    with _outbox() as db:
        db.execute("DELETE FROM pending_events WHERE event_id=?", (event["event_id"],))


def audit_event(action, description, related_service=None, user_id=None, severity="Information"):
    """Persist before delivery; an outage retains the event for flush-audit.

    Business requests remain available. Delivery/queue failures are visible in
    logs and X-Audit-Delivery. No request body, password, or token is recorded.
    """
    if not current_app.config.get("AUDIT_ENABLED", True):
        return
    if user_id is None and has_request_context():
        actor = getattr(g, "current_user", None)
        user_id = actor["id"] if actor is not None else None
    event = {"event_id": str(uuid4()), "user_id": user_id, "action": action,
             "description": description, "timestamp": utcnow(), "severity": severity,
             "related_service": related_service or current_app.config["SERVICE_NAME"]}
    try:
        with _outbox() as db:
            db.execute("INSERT INTO pending_events(event_id,payload) VALUES(?,?)",
                       (event["event_id"], json.dumps(event)))
    except (OSError, sqlite3.Error):
        current_app.logger.error("Audit outbox unavailable; event could not be retained")
        if has_request_context():
            g.audit_delivery = "failed"
        return
    try:
        sender = current_app.config.get("AUDIT_SENDER")
        if sender:
            sender(event)
            with _outbox() as db:
                db.execute("DELETE FROM pending_events WHERE event_id=?", (event["event_id"],))
        else:
            _deliver(event)
    except (ApiError, OSError, sqlite3.Error):
        current_app.logger.warning("Audit delivery delayed; event remains in the local outbox")
        if has_request_context():
            g.audit_delivery = "queued"


def install_success_audit(app, events):
    """Audit successful operations (``events`` maps endpoint -> action) and any
    401/403 not already audited by :func:`require_roles`, for a standalone service."""
    @app.after_request
    def audit_operation(response):
        endpoint = request.endpoint or ""
        if 200 <= response.status_code < 300:
            action = events.get(endpoint)
            if action:
                body = response.get_json(silent=True)
                body = body if isinstance(body, dict) else {}
                view_args = request.view_args or {}
                target = view_args.get("incident_id") or body.get("id") or view_args.get("asset_id")
                audit_event(action, f"{action}: resource {target}")
        elif response.status_code in {401, 403} and endpoint and not getattr(g, "access_denied_audited", False):
            route = request.url_rule.rule if request.url_rule else "protected endpoint"
            audit_event("ACCESS_DENIED", f"Denied {request.method} {route}", severity="Warning")
        return response


def install_audit_cli(app):
    @app.cli.command("flush-audit")
    @click.option("--limit", default=100, type=click.IntRange(1, 1000))
    def flush_audit(limit):
        """Retry queued events; stop at the first failed delivery."""
        with _outbox() as db:
            rows = db.execute("SELECT payload FROM pending_events ORDER BY rowid LIMIT ?", (limit,)).fetchall()
        delivered = 0
        for row in rows:
            try:
                _deliver(json.loads(row[0]))
            except (ApiError, OSError, sqlite3.Error) as exc:
                raise click.ClickException(f"Delivery stopped; {delivered} delivered, remaining events retained") from exc
            delivered += 1
        click.echo(f"Delivered {delivered} queued events")

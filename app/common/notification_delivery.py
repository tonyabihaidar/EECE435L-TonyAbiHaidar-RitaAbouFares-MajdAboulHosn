"""Authenticated Service 8 delivery with explicit opt-in and durable retries."""
from contextlib import contextmanager
from functools import wraps
import hmac
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

import click
from flask import current_app, g, has_request_context, request

from app.common.errors import ApiError
from app.common.service_runtime import audit_event, request_json, utcnow


def trusted_notification_token(config_key):
    """Keep notification credentials independent of public and audit credentials."""
    def decorate(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            expected = current_app.config.get(config_key, '')
            supplied = request.headers.get('X-Service-Token', '')
            if not expected:
                raise ApiError(503, 'Notification service authentication is not configured')
            if not supplied or not hmac.compare_digest(expected.encode(), supplied.encode()):
                if current_app.config.get('SERVICE_NAME') == 'notifications':
                    audit_event('ACCESS_DENIED','Rejected notification service authentication',severity='Warning')
                raise ApiError(401, 'Invalid service authentication')
            return fn(*args, **kwargs)
        return wrapper
    return decorate


@contextmanager
def outbox():
    path = Path(current_app.config['NOTIFICATION_OUTBOX'])
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=2)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS notification_outbox(event_id TEXT PRIMARY KEY,payload TEXT NOT NULL)')
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def deliver(event):
    key = current_app.config.get('NOTIFICATION_INGEST_TOKEN', '')
    if not key:
        raise ApiError(503, 'Notification ingestion credential is not configured')
    result = request_json('POST', current_app.config['NOTIFICATION_EVENTS_URL'], payload=event,
        headers={'X-Service-Token':key}, service='notifications')
    if not isinstance(result, dict) or result.get('event_id') != event['event_id'] or result.get('accepted') is not True:
        raise ApiError(502, 'Invalid notification delivery acknowledgement')
    with outbox() as db:
        db.execute('DELETE FROM notification_outbox WHERE event_id=?', (event['event_id'],))


def notification_event(kind, resource_id, severity='Low', user_id=None):
    """Called only after a successful source operation. No passwords or bearer tokens."""
    if not current_app.config.get('NOTIFICATIONS_ENABLED', False):
        return
    event = dict(event_id=str(uuid4()), kind=kind, resource_id=resource_id,
                 severity=severity, user_id=user_id, timestamp=utcnow())
    try:
        with outbox() as db:
            db.execute('INSERT INTO notification_outbox VALUES(?,?)',
                       (event['event_id'], json.dumps(event, sort_keys=True)))
    except (OSError, sqlite3.Error):
        current_app.logger.error('Notification event could not be retained in outbox')
        if has_request_context():
            g.notification_delivery = 'failed'
        return
    try:
        deliver(event)
    except (ApiError, OSError, sqlite3.Error):
        current_app.logger.warning('Notification delivery delayed; event retained for retry')
        if has_request_context():
            g.notification_delivery = 'queued'


def install_notification_delivery(app):
    @app.after_request
    def delivery_status(response):
        if getattr(g, 'notification_delivery', None):
            response.headers['X-Notification-Delivery'] = g.notification_delivery
        return response

    @app.cli.command('flush-notifications')
    @click.option('--limit', default=100, type=click.IntRange(1,1000))
    def flush_notifications(limit):
        """Retry pending events; stop on failure without discarding pending work."""
        with outbox() as db:
            rows = db.execute('SELECT payload FROM notification_outbox ORDER BY rowid LIMIT ?', (limit,)).fetchall()
        count = 0
        for row in rows:
            try:
                deliver(json.loads(row[0]))
            except (ApiError, OSError, sqlite3.Error) as exc:
                raise click.ClickException(f'Delivery stopped after {count}; pending events retained') from exc
            count += 1
        click.echo(f'Delivered {count} notification events')

"""Majd Aboul Hosn's Notification and Alert Management application."""
from pathlib import Path
import click

from app.common.service_runtime import new_app
from app.database.connection import get_db


def initialize(db):
    """Create the notification tables; upgrade an older notifications table in place.

    Older databases declared notifications.user_id ON DELETE RESTRICT, which made every account that
    had received the automatic new-account notification impossible to delete. The table is rebuilt
    with ON DELETE CASCADE, keeping every row.
    """
    schema = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
    exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='notifications'").fetchone()
    legacy = exists and any(row['from'] == 'user_id' and row['on_delete'].upper() != 'CASCADE'
                            for row in db.execute('PRAGMA foreign_key_list(notifications)'))
    if not legacy:
        db.executescript(schema)
        db.commit()
        return
    db.execute('PRAGMA foreign_keys = OFF')
    db.executescript("""
        BEGIN;
        ALTER TABLE notifications RENAME TO notifications_old;
        DROP INDEX IF EXISTS idx_notifications_user_created;
        DROP INDEX IF EXISTS idx_notifications_type;
        DROP INDEX IF EXISTS idx_notifications_severity;
        DROP INDEX IF EXISTS idx_notifications_status;
        COMMIT;
    """)
    db.executescript(schema)
    db.executescript("""
        BEGIN;
        INSERT INTO notifications(id, user_id, title, message, notification_type, severity, status, created_at, read_at, event_id)
            SELECT id, user_id, title, message, notification_type, severity, status, created_at, read_at, event_id
            FROM notifications_old;
        DROP TABLE notifications_old;
        COMMIT;
    """)
    db.execute('PRAGMA foreign_keys = ON')
    db.commit()


def create_app(test_config=None):
    app = new_app('notifications', test_config)
    from app.services.notifications.routes import bp
    app.register_blueprint(bp)
    from app.common.majd_errors import install_majd_error_handling
    install_majd_error_handling(app, '/MajdAboulHosn/notifications')
    from app.common.majd_breaker import install_majd_breakers
    install_majd_breakers(app, '/MajdAboulHosn/notifications', ['identity', 'identity-lookup'])
    from app.common import majd_health as health
    health.install_majd_health(app, '/MajdAboulHosn/notifications', tables=['notifications', 'notification_events', 'users'],
        http_checks=[('identity', health.identity_url, True),
                     ('recipient_lookup', health.recipient_lookup_url, True),
                     ('audit', health.audit_url, False)],
        required_settings=['NOTIFICATION_IDENTITY_TOKEN', 'NOTIFICATION_INGEST_TOKEN'])

    @app.cli.command('init-db')
    def init_db_command():
        db = get_db()
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone() is None:
            raise click.ClickException('Initialize identity in the shared database first (users required)')
        initialize(db)
        click.echo('Notification database initialized; existing records preserved')

    return app

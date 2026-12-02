"""Independent Security Audit Logging application (Rita Abou Fares)."""
from pathlib import Path

import click

from app.common.service_runtime import new_app
from app.database.connection import get_db


def _read(name):
    return Path(__file__).with_name(name).read_text(encoding="utf-8")


def init_db():
    """Add audit tables to this service's database without deleting existing data.

    When the identity ``users`` table is in the same database, ``logs.user_id`` becomes a real
    foreign key (``ON DELETE SET NULL``); an older ``logs`` table without it is rebuilt in place,
    keeping every row (actor ids of accounts that no longer exist become NULL). A standalone audit
    database has no ``users`` table and keeps the logical, nullable reference.
    """
    db = get_db()
    has_users = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'").fetchone()
    if not has_users:
        db.executescript(_read("schema.sql"))
        db.commit()
        return
    has_logs = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'logs'").fetchone()
    if has_logs and not db.execute("PRAGMA foreign_key_list(logs)").fetchall():
        db.execute("PRAGMA foreign_keys = OFF")
        db.executescript("""
            BEGIN;
            DROP TRIGGER IF EXISTS logs_no_update;
            ALTER TABLE logs RENAME TO logs_unlinked;
            DROP INDEX IF EXISTS idx_logs_user;
            DROP INDEX IF EXISTS idx_logs_timestamp;
            DROP INDEX IF EXISTS idx_logs_action;
            DROP INDEX IF EXISTS idx_logs_user_time;
            DROP INDEX IF EXISTS idx_logs_action_time;
            COMMIT;
        """)
        db.executescript(_read("schema_linked.sql"))
        db.executescript("""
            BEGIN;
            INSERT INTO logs(id, user_id, action, description, timestamp, severity, related_service, event_id)
                SELECT id, CASE WHEN user_id IN (SELECT id FROM users) THEN user_id END,
                       action, description, timestamp, severity, related_service, event_id
                FROM logs_unlinked;
            DROP TABLE logs_unlinked;
            COMMIT;
        """)
        db.execute("PRAGMA foreign_keys = ON")
    else:
        db.executescript(_read("schema_linked.sql"))
    db.commit()


def create_app(test_config=None):
    app = new_app("audit", test_config)
    from app.services.audit_logs.routes import bp
    app.register_blueprint(bp)

    @app.cli.command("init-db")
    def init_db_command():
        init_db()
        click.echo("Audit database initialized; existing records preserved")

    @app.cli.command("migrate-service7")
    @click.option("--backup", required=True, type=click.Path(dir_okay=False))
    def migrate_service7(backup):
        """Stop writers first. Back up and expand the old log service allowlist."""
        from app.services.audit_logs.migrations import migrate_vulnerabilities
        try:
            changed = migrate_vulnerabilities(get_db(), backup)
        except (ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo("Audit migration complete; backup preserved" if changed else "Audit schema already supports Service 7")

    @app.cli.command("migrate-service8")
    @click.option("--backup", required=True, type=click.Path(dir_okay=False))
    def migrate_service8(backup):
        """Stop writers; back up and enable vulnerability/notification audit events."""
        from app.services.audit_logs.migrations import migrate_notifications
        try:
            changed = migrate_notifications(get_db(), backup)
        except (ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo("Audit migration complete; backup preserved" if changed else "Audit schema already supports Service 8")

    @app.cli.command("migrate-service9")
    @click.option("--backup", required=True, type=click.Path(dir_okay=False))
    def migrate_service9(backup):
        """Back up and enable playbook events without changing existing log records."""
        from app.services.audit_logs.migrations import migrate_playbooks
        try:
            changed = migrate_playbooks(get_db(), backup)
        except (ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo("Audit migration complete; backup preserved" if changed else "Audit schema already supports Service 9")

    return app

"""Independent Security Audit Logging application (Rita Abou Fares)."""
from pathlib import Path

import click

from app.common.service_runtime import new_app
from app.database.connection import get_db


def init_db():
    """Add audit tables to this service's database without deleting existing data."""
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    db = get_db()
    db.executescript(schema)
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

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

    return app

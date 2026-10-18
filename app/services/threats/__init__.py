"""Rita Abou Fares' independently runnable Threat Intelligence service."""
from pathlib import Path

import click

from app.common.service_runtime import new_app
from app.database.connection import get_db


def create_app(test_config=None):
    """Create this service without changing the identity application."""
    app = new_app("threats", test_config)
    from app.services.threats.routes import bp

    app.register_blueprint(bp)

    @app.cli.command("init-db")
    def init_db_command():
        """Add missing tables without dropping existing records."""
        schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
        get_db().executescript(schema)
        get_db().commit()
        click.echo("Threat Intelligence database initialized")

    return app

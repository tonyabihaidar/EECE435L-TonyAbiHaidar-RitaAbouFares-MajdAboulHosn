"""Majd Aboul Hosn's independent Vulnerability Management application."""
from pathlib import Path

import click

from app.common.service_runtime import new_app
from app.database.connection import get_db


def create_app(test_config=None):
    app = new_app("vulnerabilities", test_config)
    from app.services.vulnerabilities.routes import bp
    app.register_blueprint(bp)
    from app.common.majd_errors import install_majd_error_handling
    install_majd_error_handling(app, '/MajdAboulHosn/vulnerabilities')

    @app.cli.command("init-db")
    def init_db_command():
        """Add owned tables; identity must first initialize users and assets."""
        db = get_db()
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets'").fetchone() is None:
            raise click.ClickException("Initialize identity in the shared database first (assets table required)")
        db.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
        db.commit()
        click.echo("Vulnerability database initialized; existing records preserved")

    return app

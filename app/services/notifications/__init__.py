"""Notification service package reserved for notification delivery."""
"""Majd Aboul Hosn's Notification and Alert Management application."""
from pathlib import Path
import click

from app.common.service_runtime import new_app
from app.database.connection import get_db


def create_app(test_config=None):
    app = new_app('notifications', test_config)
    from app.services.notifications.routes import bp
    app.register_blueprint(bp)

    @app.cli.command('init-db')
    def init_db_command():
        db = get_db()
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone() is None:
            raise click.ClickException('Initialize identity in the shared database first (users required)')
        db.executescript(Path(__file__).with_name('schema.sql').read_text(encoding='utf-8'))
        db.commit()
        click.echo('Notification database initialized; existing records preserved')

    return app

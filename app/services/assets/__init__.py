"""Asset Management Service: an independently runnable Flask application.

It authenticates callers through the identity service over HTTP and never reads
the users or sessions tables.
"""
import click

from app.common.service_runtime import install_success_audit, new_app, require_roles
from app.common.tony_errors import install_tony_errors
from app.database.connection import init_db


def create_app(test_config=None):
    """Create the assets process (default port 5007, see ``run_service.py``)."""
    app = new_app("assets", test_config)
    from app.services.assets.routes import bp

    app.register_blueprint(bp)
    install_tony_errors(app, bp.url_prefix, require_roles)
    install_success_audit(app, {
        "assets.create_asset": "ASSET_CREATED",
        "assets.update_asset": "ASSET_UPDATED",
        "assets.delete_asset": "ASSET_DELETED",
    })

    @app.cli.command("init-db")
    def init_db_command():
        """Create missing tables without dropping existing records."""
        init_db()
        click.echo("Assets database initialized")

    return app

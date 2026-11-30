"""Asset Management Service: an independently runnable Flask application.

It authenticates callers through the identity service over HTTP and never reads
the users or sessions tables.
"""
import time

import click
from flask import g

from app.common.service_runtime import install_success_audit, new_app, require_roles
from app.services.assets.cache import install_asset_cache
from app.common.tony_errors import install_tony_errors
from app.database.connection import init_db


def create_app(test_config=None):
    """Create the assets process (default port 5007, see ``run_service.py``)."""
    app = new_app("assets", test_config)
    from app.services.assets.routes import bp

    app.register_blueprint(bp)
    install_tony_errors(app, bp.url_prefix, require_roles)
    install_asset_cache(app)

    @app.before_request
    def start_timer():
        g.request_started = time.perf_counter()

    @app.after_request
    def cache_and_timing_headers(response):
        # X-Cache shows HIT/MISS/BYPASS; Server-Timing gives the server-side
        # duration in ms so response-time gains can be measured per request.
        outcome = getattr(g, "asset_cache", None)
        if outcome:
            response.headers["X-Cache"] = outcome
        started = getattr(g, "request_started", None)
        if started is not None:
            response.headers["Server-Timing"] = f"app;dur={(time.perf_counter() - started) * 1000:.2f}"
        return response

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

"""Incident Management Service: an independently runnable Flask application.

It authenticates callers through the identity service and validates reporters,
analysts and affected assets through the identity and assets services over HTTP.
"""
import click

from app.common.service_runtime import install_success_audit, new_app, require_roles
from app.common.tony_errors import install_tony_errors
from app.database.connection import init_db


def create_app(test_config=None):
    """Create the incidents process (default port 5008, see ``run_service.py``)."""
    app = new_app("incidents", test_config)
    from app.services.incidents.routes import bp

    app.register_blueprint(bp)
    install_tony_errors(app, bp.url_prefix, require_roles)
    from app.common.majd_identity_integration import install_source_notification_events
    install_source_notification_events(app)
    install_success_audit(app, {
        "incidents.create_incident": "INCIDENT_CREATED",
        "incidents.assign_incident": "INCIDENT_ASSIGNED",
        "incidents.update_incident_status": "INCIDENT_STATUS_CHANGED",
        "incidents.add_investigation_note": "INCIDENT_NOTE_ADDED",
    })

    @app.cli.command("init-db")
    def init_db_command():
        """Create missing tables without dropping existing records."""
        init_db()
        click.echo("Incidents database initialized")

    return app

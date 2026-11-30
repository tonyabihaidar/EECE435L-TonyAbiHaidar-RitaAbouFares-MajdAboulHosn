"""Application package and Flask application factory.

The package exposes :func:`create_app`, which configures the database,
error handlers, command-line commands, and service blueprints.
"""
from pathlib import Path
import os
import sqlite3
import click
from flask import Flask, app, jsonify
from werkzeug.security import generate_password_hash
from app.common.errors import ApiError
from app.database.connection import close_db, get_db, init_db
from app.common.service_runtime import configuration, install_audit_cli, install_errors, audit_event


def create_app(test_config=None):
    app = Flask(__name__)
    default_db = Path(__file__).resolve().parents[1] / "instance" / "security.db"
    app.config.update(DATABASE=str(default_db), JSON_SORT_KEYS=False)
    app.config.update(configuration("identity"), MAX_CONTENT_LENGTH=1024 * 1024)
    if test_config:
        app.config.update(test_config)
        if test_config.get("TESTING") and "NOTIFICATIONS_ENABLED" not in test_config:
            app.config["NOTIFICATIONS_ENABLED"] = False
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)

    @app.errorhandler(ApiError)
    def handle_api_error(exc):
        return jsonify({"status": "error", "message": exc.message}), exc.status

    @app.errorhandler(405)
    def method_not_allowed(_exc):
        return jsonify({"status": "error", "message": "Method not allowed"}), 405

    @app.errorhandler(404)
    def not_found(_exc):
        return jsonify({"status": "error", "message": "Endpoint not found"}), 404

    from app.services.users.routes import bp
    app.register_blueprint(bp)
    from app.services.users.rate_limit import install_rate_limits
    install_rate_limits(app)

    from app.common.identity_integration import install_identity_integration
    install_identity_integration(app)
    from app.common.majd_identity_integration import install_majd_identity_integration
    from app.common.notification_delivery import install_notification_delivery
    install_majd_identity_integration(app)
    install_notification_delivery(app)
    install_audit_cli(app)
    install_errors(app)
    from app.common.auth import require_roles as identity_roles
    from app.common.tony_errors import install_tony_errors
    install_tony_errors(app, "/TonyAbiHaidar/users", identity_roles)

    @app.cli.command("init-db")
    def init_db_command():
        init_db()
        click.echo("Database initialized")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.option("--full-name", prompt=True)
    @click.option("--department", default="IT", show_default=True)
    @click.password_option(confirmation_prompt=True)
    def create_admin(username, email, full_name, department, password):
        """Create the first administrator locally.

        This command is never exposed by public REST endpoints.

        :param username: Login name for the administrator.
        :type username: str
        :param email: Email address for the administrator.
        :type email: str
        :param full_name: Display name for the administrator.
        :type full_name: str
        :param department: Organizational department.
        :type department: str
        :param password: Administrator password.
        :type password: str
        :returns: None. The command writes a confirmation message to the
            command-line output.
        :rtype: None
        :raises click.ClickException: If the password is too short or the
            username or email already exists.
        """
        if len(password) < 12:
            raise click.ClickException("Password must contain at least 12 characters")
        try:
            db = get_db()
            cursor = db.execute("""INSERT INTO users(full_name,username,email,password_hash,department,role,account_status)
                       VALUES(?,?,?,?,?,'Administrator','Active')""",
                       (full_name,username,email,generate_password_hash(password),department))
            db.commit()
            audit_event("USER_CREATED", f"Bootstrap administrator created: resource {cursor.lastrowid}",
                        related_service="users", user_id=cursor.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise click.ClickException("Username or email already in use") from exc
        click.echo("Administrator created")

    return app

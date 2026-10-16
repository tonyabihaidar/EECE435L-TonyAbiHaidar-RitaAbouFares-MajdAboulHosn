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


def create_app(test_config=None):
    """Create and configure the Flask application.

    :param test_config: Optional mapping of configuration overrides, normally
        supplied by tests.
    :type test_config: dict or None
    :returns: A configured Flask application instance.
    :rtype: flask.Flask
    """
    app = Flask(__name__)
    default_db = Path(__file__).resolve().parents[1] / "instance" / "security.db"
    app.config.update(DATABASE=str(default_db), JSON_SORT_KEYS=False)
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)

    @app.errorhandler(ApiError)
    def handle_api_error(exc):
        """Serialize an :class:`ApiError` as a JSON response.

        :param exc: Application error raised while handling the request.
        :type exc: app.common.errors.ApiError
        :returns: JSON response and HTTP status code.
        :rtype: tuple[flask.Response, int]
        """
        return jsonify({"status": "error", "message": exc.message}), exc.status

    @app.errorhandler(405)
    def method_not_allowed(_exc):
        """Return a JSON response when an HTTP method is unsupported.

        :param _exc: Flask HTTP exception for the failed request.
        :type _exc: werkzeug.exceptions.HTTPException
        :returns: JSON response and HTTP 405 status code.
        :rtype: tuple[flask.Response, int]
        """
        return jsonify({"status": "error", "message": "Method not allowed"}), 405

    @app.errorhandler(404)
    def not_found(_exc):
        """Return a JSON response when an endpoint does not exist.

        :param _exc: Flask HTTP exception for the failed request.
        :type _exc: werkzeug.exceptions.HTTPException
        :returns: JSON response and HTTP 404 status code.
        :rtype: tuple[flask.Response, int]
        """
        return jsonify({"status": "error", "message": "Endpoint not found"}), 404

    from app.services.users.routes import bp
    app.register_blueprint(bp)

    from app.services.assets.routes import bp as assets_bp
    app.register_blueprint(assets_bp)
    
    from app.services.incidents.routes import bp as incidents_bp
    app.register_blueprint(incidents_bp)

    @app.cli.command("init-db")
    def init_db_command():
        """Initialize the configured SQLite database.

        :returns: None. The command writes a confirmation message to the
            command-line output.
        :rtype: None
        """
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
            db.execute("""INSERT INTO users(full_name,username,email,password_hash,department,role,account_status)
                       VALUES(?,?,?,?,?,'Administrator','Active')""",
                       (full_name,username,email,generate_password_hash(password),department))
            db.commit()
        except sqlite3.IntegrityError as exc:
            raise click.ClickException("Username or email already in use") from exc
        click.echo("Administrator created")

    return app

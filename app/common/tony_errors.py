"""Consistent 500 handling for the Users, Assets and Incidents services.

The shared runtime already maps :class:`~app.common.errors.ApiError`,
Werkzeug HTTP errors and SQLite failures to JSON bodies of the form
``{"status": "error", "message": ...}``. This module adds the last safety net:
any *unexpected* exception becomes a generic HTTP 500 with the same body shape.
The traceback is written to the server log under a random request id; the
client receives only that id, never the exception text, SQL, file paths or
configuration values.

It also offers an opt-in fault-injection route so the 500 response can be
demonstrated. The route does not exist unless ``FAULT_INJECTION_ENABLED`` is
true, and even then it is restricted to administrators.
"""
import os
from uuid import uuid4

from flask import jsonify

FAULT_FLAG = "FAULT_INJECTION_ENABLED"


def _flag_enabled(app):
    """Return whether fault injection is enabled for ``app``.

    Test configuration wins; otherwise the environment (or ``.env``) decides.

    :param app: Flask application being configured.
    :type app: flask.Flask
    :returns: ``True`` only for an explicit opt-in.
    :rtype: bool
    """
    if FAULT_FLAG not in app.config:
        app.config[FAULT_FLAG] = os.getenv(FAULT_FLAG, "false").strip().lower() == "true"
    return app.config[FAULT_FLAG] is True


def install_tony_errors(app, prefix, require_roles):
    """Register the generic 500 handler and the optional fault route.

    Flask chooses the most specific handler, so ``ApiError``,
    ``HTTPException`` and ``sqlite3.Error`` keep their existing handlers; this
    one only receives exceptions nobody anticipated.

    :param app: Flask application to configure.
    :type app: flask.Flask
    :param prefix: Service URL prefix, e.g. ``/TonyAbiHaidar/assets``.
    :type prefix: str
    :param require_roles: Role decorator used by the service.
    :type require_roles: collections.abc.Callable
    """

    @app.errorhandler(Exception)
    def unexpected_error(exc):
        request_id = uuid4().hex
        # Full details stay on the server, correlated by request_id.
        app.logger.error("Unhandled %s [request_id=%s]", type(exc).__name__, request_id, exc_info=exc)
        return jsonify(status="error", message="Internal server error", request_id=request_id), 500

    if not _flag_enabled(app):
        return

    @require_roles("Administrator")
    def simulate_fault():
        # The message deliberately contains "secret" details to prove that
        # none of them reach the client.
        raise RuntimeError("Simulated failure: DATABASE=instance/security.db token=not-for-clients")

    app.add_url_rule(prefix.rstrip("/") + "/diagnostics/fault", endpoint="tony_simulate_fault",
                     view_func=simulate_fault, methods=["GET"])

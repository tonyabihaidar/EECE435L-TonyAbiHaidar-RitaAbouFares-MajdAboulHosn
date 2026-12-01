"""Sprint 2 error handling for Majd Aboul Hosn's services (7 Vulnerabilities,
8 Notifications, 9 Playbooks).

Every error leaves these services as {"status": "error", "message": ...}:

    400  invalid input, missing fields, malformed JSON or query  (ApiError)
    401  missing, malformed or expired bearer / service token     (ApiError)
    403  authenticated caller whose role may not do this         (ApiError)
    404  missing record or unknown endpoint
    405  wrong HTTP method on an existing endpoint
    500  unexpected failure: logged with traceback and an error_id,
         the client only gets the error_id, never exception text
    503  a dependency (Identity, Assets, the database, a breaker that is open)
         is unavailable                                          (ApiError)

The shared handlers in service_runtime.install_errors stay in place; this module
adds the 500 handler, short 404/405 messages and an opt-in fault-injection
route so a real 500 can be demonstrated without breaking real code.
"""
import os
from uuid import uuid4

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from app.common.service_runtime import require_roles


def _flag(app, key, env):
    if key in app.config:
        return bool(app.config[key])
    return os.getenv(env, 'false').strip().lower() == 'true'


def install_majd_error_handling(app, prefix):
    """Install the 404/405/500 handlers and, when enabled, the 500 demo route."""

    @app.errorhandler(404)
    def not_found(_exc):
        return jsonify(status='error', message='Endpoint not found'), 404

    @app.errorhandler(405)
    def method_not_allowed(_exc):
        return jsonify(status='error', message='Method not allowed for this endpoint'), 405

    @app.errorhandler(Exception)
    def unexpected_error(exc):
        if isinstance(exc, HTTPException):
            return exc
        error_id = uuid4().hex[:12]
        # Full details stay in the server log only.
        app.logger.error('Unhandled %s on %s %s [error_id=%s]', type(exc).__name__,
                         request.method, request.path, error_id, exc_info=exc)
        return jsonify(status='error', error_id=error_id,
                       message='Internal server error; the failure was logged for investigation'), 500

    if _flag(app, 'FAULT_INJECTION', 'MAJD_FAULT_INJECTION'):
        @app.get(prefix + '/_diagnostics/server-error', endpoint='majd_fault_injection')
        @require_roles('Administrator')
        def fault_injection():
            """Raise an unexpected exception whose text must never reach the client."""
            raise RuntimeError('Simulated failure: C:/srv/instance/security.db token=demo-secret-value')

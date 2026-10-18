"""Request authentication and role-permission helpers.

These functions validate bearer tokens and expose a decorator for protecting
Flask routes with role-based access control.
"""
from functools import wraps
from flask import request, g
from app.common.errors import ApiError
from app.services.users.repository import UserRepository


def optional_identity():
    """Return the active user represented by an optional bearer token.

    :returns: The authenticated database row, or ``None`` when no
        authorization header is supplied.
    :rtype: sqlite3.Row or None
    :raises ApiError: If a supplied header or token is invalid.
    """
    value = request.headers.get("Authorization")
    if value is None:
        return None
    scheme, sep, token = value.partition(" ")
    if scheme.lower() != "bearer" or not sep or not token.strip():
        raise ApiError(401, "Invalid authorization header")
    row = UserRepository().session_user(token.strip())
    if row is None:
        raise ApiError(401, "Invalid or expired token")
    g.current_user = row
    return row


def require_roles(*roles):
    """Restrict a route to authenticated users with one of ``roles``.

    :param roles: Role names permitted to invoke the decorated route.
    :type roles: str
    :returns: A decorator that adds authentication and authorization checks.
    :rtype: collections.abc.Callable
    """

    def decorate(fn):
        """Wrap a route with authentication and role checks.

        :param fn: Flask route function to protect.
        :type fn: collections.abc.Callable
        :returns: Decorated route function.
        :rtype: collections.abc.Callable
        """

        @wraps(fn)
        def wrapper(*args, **kwargs):
            """Authenticate the request before invoking the wrapped route.

            :param args: Positional arguments passed to the route.
            :param kwargs: Keyword arguments passed to the route.
            :returns: The wrapped route's response.
            :rtype: flask.Response
            :raises ApiError: If authentication or authorization fails.
            """
            identity = optional_identity()
            if identity is None:
                raise ApiError(401, "Authentication required")
            g.current_user = identity
            if identity["role"] not in roles:
                raise ApiError(403, "Insufficient permissions")
            return fn(*args, **kwargs)
        return wrapper
    return decorate

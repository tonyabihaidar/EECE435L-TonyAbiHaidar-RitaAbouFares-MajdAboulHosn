"""Request authentication and role permissions."""
from functools import wraps
from flask import request, g
from app.common.errors import ApiError
from app.services.users.repository import UserRepository


def optional_identity():
    """Return active user or None if no bearer header; reject invalid supplied headers."""
    value = request.headers.get("Authorization")
    if value is None:
        return None
    scheme, sep, token = value.partition(" ")
    if scheme.lower() != "bearer" or not sep or not token.strip():
        raise ApiError(401, "Invalid authorization header")
    row = UserRepository().session_user(token.strip())
    if row is None:
        raise ApiError(401, "Invalid or expired token")
    return row


def require_roles(*roles):
    """Restrict a route to authenticated users whose role is allowed."""

    def decorate(fn):
        """Wrap a route with authentication and role checks."""

        @wraps(fn)
        def wrapper(*args, **kwargs):
            """Authenticate the request before invoking the wrapped route."""
            identity = optional_identity()
            if identity is None:
                raise ApiError(401, "Authentication required")
            g.current_user = identity
            if identity["role"] not in roles:
                raise ApiError(403, "Insufficient permissions")
            return fn(*args, **kwargs)
        return wrapper
    return decorate

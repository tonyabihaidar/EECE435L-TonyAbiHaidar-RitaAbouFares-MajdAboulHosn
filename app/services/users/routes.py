"""Six assignment-specified Users & Identity REST endpoints."""
from flask import Blueprint, jsonify, request, g
from app.common.auth import optional_identity, require_roles
from app.services.users.service import UserService

bp = Blueprint("users", __name__, url_prefix="/TonyAbiHaidar/users")


@bp.post("/register")
def register():
    """Register a user and return the created public profile.

    :returns: JSON representation of the created user and HTTP 201.
    :rtype: flask.Response
    """
    actor = optional_identity()
    user = UserService().register(request.get_json(silent=True), actor)
    return jsonify(user), 201


@bp.post("/login")
def login():
    """Authenticate a user and return a bearer token.

    :returns: JSON response containing the access token and user profile.
    :rtype: flask.Response
    """
    return jsonify(UserService().login(request.get_json(silent=True)))


@bp.get("")
@require_roles("Administrator", "Auditor")
def list_users():
    """Return all user profiles for authorized staff.

    :returns: JSON array of public user profiles.
    :rtype: flask.Response
    """
    return jsonify(UserService().list_users())


@bp.get("/<string:username>")
@require_roles("Administrator", "Auditor", "Regular User")
def get_user(username):
    """Return the requested user profile when access is permitted.

    :param username: Login name in the URL.
    :type username: str
    :returns: JSON representation of the requested user.
    :rtype: flask.Response
    """
    return jsonify(UserService().get_user(username, g.current_user))


@bp.put("/<int:user_id>")
@require_roles("Administrator", "Regular User")
def update_user(user_id):
    """Update an authorized user's profile.

    :param user_id: User primary key in the URL.
    :type user_id: int
    :returns: JSON representation of the updated user.
    :rtype: flask.Response
    """
    return jsonify(UserService().update_user(user_id, request.get_json(silent=True), g.current_user))


@bp.delete("/<int:user_id>")
@require_roles("Administrator")
def delete_user(user_id):
    """Delete a user account for an authorized administrator.

    :param user_id: User primary key in the URL.
    :type user_id: int
    :returns: JSON confirmation response.
    :rtype: flask.Response
    """
    UserService().delete_user(user_id, g.current_user)
    return jsonify({"message": "User deleted"})

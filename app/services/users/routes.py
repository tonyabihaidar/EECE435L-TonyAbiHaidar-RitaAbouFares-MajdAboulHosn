"""Six assignment-specified Users & Identity REST endpoints."""
from flask import Blueprint, jsonify, request, g
from app.common.auth import optional_identity, require_roles
from app.services.users.service import UserService

bp = Blueprint("users", __name__, url_prefix="/users")


@bp.post("/register")
def register():
    """Register a user and return the created public profile."""
    actor = optional_identity()
    user = UserService().register(request.get_json(silent=True), actor)
    return jsonify(user), 201


@bp.post("/login")
def login():
    """Authenticate a user and return a bearer token."""
    return jsonify(UserService().login(request.get_json(silent=True)))


@bp.get("")
@require_roles("Administrator", "Auditor")
def list_users():
    """Return all user profiles for authorized staff."""
    return jsonify(UserService().list_users())


@bp.get("/<string:username>")
@require_roles("Administrator", "Auditor", "Regular User")
def get_user(username):
    """Return the requested user profile when access is permitted."""
    return jsonify(UserService().get_user(username, g.current_user))


@bp.put("/<int:user_id>")
@require_roles("Administrator", "Regular User")
def update_user(user_id):
    """Update an authorized user's profile."""
    return jsonify(UserService().update_user(user_id, request.get_json(silent=True), g.current_user))


@bp.delete("/<int:user_id>")
@require_roles("Administrator")
def delete_user(user_id):
    """Delete a user account for an authorized administrator."""
    UserService().delete_user(user_id, g.current_user)
    return jsonify({"message": "User deleted"})

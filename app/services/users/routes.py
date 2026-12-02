"""Six assignment-specified Users & Identity REST endpoints."""
from flask import Blueprint, jsonify, request, g
from app.common.auth import optional_identity, require_roles
from app.common.errors import ApiError
from app.common.service_runtime import audit_event
from app.services.users.mfa import MfaService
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


@bp.post("/login/mfa")
def login_mfa():
    """Second login step for MFA-enabled accounts (Sprint 2).

    :returns: JSON response containing the access token and user profile.
    :rtype: flask.Response
    """
    try:
        result = UserService().complete_mfa_login(request.get_json(silent=True))
    except ApiError as exc:
        if exc.status == 401:
            audit_event("MFA_LOGIN_FAILURE", f"MFA login failed: {exc.message}",
                        related_service="users", severity="Warning")
        raise
    audit_event("MFA_LOGIN_SUCCESS", "MFA login succeeded", related_service="users",
                user_id=result["user"]["id"])
    return jsonify(result)


@bp.post("/mfa/enroll")
@require_roles("Administrator")
def mfa_enroll():
    """Start TOTP enrollment for the calling administrator (Sprint 2).

    :returns: Shared secret and ``otpauth://`` provisioning URI.
    :rtype: flask.Response
    """
    return jsonify(MfaService().enroll(g.current_user)), 201


@bp.post("/mfa/verify")
@require_roles("Administrator")
def mfa_verify():
    """Confirm enrollment with the first valid TOTP code (Sprint 2).

    :returns: JSON confirmation that MFA is enabled.
    :rtype: flask.Response
    """
    try:
        result = MfaService().confirm(g.current_user, request.get_json(silent=True))
    except ApiError as exc:
        if exc.status == 401:
            audit_event("MFA_VERIFICATION_FAILURE", "MFA enrollment code rejected",
                        related_service="users", severity="Warning")
        raise
    audit_event("MFA_ENABLED", f"MFA_ENABLED: resource {g.current_user['id']}", related_service="users")
    return jsonify(result)


@bp.get("/mfa/status")
@require_roles("Administrator")
def mfa_status():
    """Report whether the calling administrator has MFA enabled (Sprint 2).

    :returns: JSON MFA status.
    :rtype: flask.Response
    """
    return jsonify(MfaService().status(g.current_user))


@bp.post("/mfa/disable")
@require_roles("Administrator")
def mfa_disable():
    """Disable MFA after verifying a current code (Sprint 2).

    :returns: JSON confirmation that MFA is disabled.
    :rtype: flask.Response
    """
    result = MfaService().disable(g.current_user, request.get_json(silent=True))
    audit_event("MFA_DISABLED", f"MFA_DISABLED: resource {g.current_user['id']}",
                related_service="users", severity="Warning")
    return jsonify(result)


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
    # Sprint 2 MFA step-up: deleting an account needs a fresh TOTP code.
    MfaService().require_step_up(g.current_user, request.headers.get("X-MFA-Code"))
    UserService().delete_user(user_id, g.current_user)
    return jsonify({"message": "User deleted"})

"""Minimal HTTP identity and automatic audit integration for the existing app."""
from flask import Blueprint, g, jsonify, request

from app.common.auth import optional_identity, require_roles
from app.common.errors import ApiError
from app.common.service_runtime import audit_event, positive_id
from app.services.users.repository import UserRepository

bp = Blueprint("rita_identity", __name__, url_prefix="/RitaAbouFares/identity")


@bp.get("")
def whoami():
    """Validate the existing bearer session; return only auth-relevant fields."""
    actor = optional_identity()
    if actor is None:
        raise ApiError(401, "Authentication required")
    return jsonify(id=actor["id"], role=actor["role"], account_status=actor["account_status"])


@bp.get("/users/<int:user_id>")
@require_roles("Administrator", "Auditor")
def lookup_user(user_id):
    """Support audit actor validation without exposing private profiles."""
    positive_id(user_id, "user_id")
    row = UserRepository().get_by_id(user_id)
    if row is None:
        raise ApiError(404, "User not found")
    return jsonify(id=row["id"], role=row["role"], account_status=row["account_status"])


def install_identity_integration(app):
    app.register_blueprint(bp)

    @app.before_request
    def remember_role_for_audit():
        # A future teammate-owned role-update operation using this endpoint
        # will be audited too. This does not add a role-changing operation.
        if request.endpoint == "users.update_user":
            actor = optional_identity()
            target = request.view_args["user_id"]
            if actor is None or not (actor["role"] == "Administrator" or (actor["role"] == "Regular User" and actor["id"] == target)):
                return
            positive_id(target, "user_id")
            row = UserRepository().get_by_id(request.view_args["user_id"])
            g.audit_old_role = row["role"] if row is not None else None

    @app.after_request
    def record_identity_asset_and_incident_events(response):
        endpoint = request.endpoint or ""
        # Introspection is performed by every service. The originating service
        # records denials, avoiding duplicate/recursive authentication events.
        if endpoint == "rita_identity.whoami":
            return response
        body = response.get_json(silent=True)
        body = body if isinstance(body, dict) else {}
        actor = getattr(g, "current_user", None)
        actor_id = actor["id"] if actor is not None else None
        if endpoint == "users.login":
            success = 200 <= response.status_code < 300
            user = body.get("user", {}) if success else {}
            audit_event("LOGIN_SUCCESS" if success else "LOGIN_FAILURE",
                        "Login succeeded" if success else "Login failed",
                        related_service="users", user_id=user.get("id"),
                        severity="Information" if success else "Warning")
        elif response.status_code in {401, 403}:
            route = request.url_rule.rule if request.url_rule else "protected endpoint"
            audit_event("ACCESS_DENIED", f"Denied {request.method} {route}",
                        related_service=endpoint.split(".", 1)[0] if endpoint.startswith(("assets.", "incidents.")) else "users",
                        severity="Warning")
        elif 200 <= response.status_code < 300:
            events = {
                "users.register": ("USER_CREATED", "users"),
                "users.update_user": ("USER_UPDATED", "users"),
                "users.delete_user": ("USER_DELETED", "users"),
                "assets.create_asset": ("ASSET_CREATED", "assets"),
                "assets.update_asset": ("ASSET_UPDATED", "assets"),
                "assets.delete_asset": ("ASSET_DELETED", "assets"),
                "incidents.create_incident": ("INCIDENT_CREATED", "incidents"),
                "incidents.assign_incident": ("INCIDENT_ASSIGNED", "incidents"),
                "incidents.update_incident_status": ("INCIDENT_STATUS_CHANGED", "incidents"),
                "incidents.add_investigation_note": ("INCIDENT_NOTE_ADDED", "incidents"),
            }
            event = events.get(endpoint)
            if event:
                action, service = event
                if endpoint == "users.update_user" and body.get("role") != getattr(g, "audit_old_role", None):
                    action = "ROLE_CHANGED"
                # Notes have their own id; existing incident operations must target the incident.
                target = ((request.view_args or {}).get("incident_id") or body.get("id")
                          or (request.view_args or {}).get("user_id") or (request.view_args or {}).get("asset_id"))
                # Anonymous registration is an actual self-registration event.
                if endpoint == "users.register" and actor_id is None:
                    actor_id = body.get("id")
                audit_event(action, f"{action}: resource {target}", related_service=service, user_id=actor_id)
        if getattr(g, "audit_delivery", None):
            response.headers["X-Audit-Delivery"] = g.audit_delivery
        return response

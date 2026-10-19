"""Six incident API routes required by Sprint I."""
from flask import Blueprint, jsonify, request, g
from app.common.service_runtime import require_roles
from app.services.incidents.service import IncidentService

bp = Blueprint("incidents", __name__, url_prefix="/TonyAbiHaidar/incidents")


@bp.post("")
@require_roles("Administrator", "Regular User")
def create_incident():
    """Create an incident for an administrator or regular user.

    :returns: Created incident JSON response and HTTP 201.
    :rtype: flask.Response
    """
    return jsonify(IncidentService().create(request.get_json(silent=True), g.current_user)), 201


@bp.get("")
@require_roles("Administrator", "Auditor")
def list_incidents():
    """List incidents for administrators and auditors.

    :returns: JSON array of detailed incidents.
    :rtype: flask.Response
    """
    return jsonify(IncidentService().list_all())


@bp.get("/<int:incident_id>")
@require_roles("Administrator", "Security Analyst", "Regular User", "Auditor")
def get_incident(incident_id):
    """Return an incident visible to the current user.

    :param incident_id: Incident primary key from the URL.
    :type incident_id: int
    :returns: Detailed incident JSON response.
    :rtype: flask.Response
    """
    return jsonify(IncidentService().get(incident_id, g.current_user))


@bp.put("/<int:incident_id>/assign")
@require_roles("Administrator")
def assign_incident(incident_id):
    """Assign an incident to a Security Analyst.

    :param incident_id: Incident primary key from the URL.
    :type incident_id: int
    :returns: Updated incident JSON response.
    :rtype: flask.Response
    """
    return jsonify(IncidentService().assign(incident_id, request.get_json(silent=True)))


@bp.put("/<int:incident_id>/status")
@require_roles("Administrator", "Security Analyst")
def update_incident_status(incident_id):
    """Advance an incident to its next lifecycle status.

    :param incident_id: Incident primary key from the URL.
    :type incident_id: int
    :returns: Updated incident JSON response.
    :rtype: flask.Response
    """
    return jsonify(IncidentService().update_status(incident_id, request.get_json(silent=True), g.current_user))


@bp.post("/<int:incident_id>/notes")
@require_roles("Administrator", "Security Analyst")
def add_investigation_note(incident_id):
    """Add an investigation note to an incident.

    :param incident_id: Incident primary key from the URL.
    :type incident_id: int
    :returns: Created note JSON response and HTTP 201.
    :rtype: flask.Response
    """
    return jsonify(IncidentService().add_note(incident_id, request.get_json(silent=True), g.current_user)), 201

"""Six incident API routes required by Sprint I."""
from flask import Blueprint, jsonify, request, g
from app.common.auth import require_roles
from app.services.incidents.service import IncidentService

bp = Blueprint("incidents", __name__, url_prefix="/incidents")


@bp.post("")
@require_roles("Administrator", "Regular User")
def create_incident():
    return jsonify(IncidentService().create(request.get_json(silent=True), g.current_user)), 201


@bp.get("")
@require_roles("Administrator", "Auditor")
def list_incidents():
    return jsonify(IncidentService().list_all())


@bp.get("/<int:incident_id>")
@require_roles("Administrator", "Security Analyst", "Regular User", "Auditor")
def get_incident(incident_id):
    return jsonify(IncidentService().get(incident_id, g.current_user))


@bp.put("/<int:incident_id>/assign")
@require_roles("Administrator")
def assign_incident(incident_id):
    return jsonify(IncidentService().assign(incident_id, request.get_json(silent=True)))


@bp.put("/<int:incident_id>/status")
@require_roles("Administrator", "Security Analyst")
def update_incident_status(incident_id):
    return jsonify(IncidentService().update_status(incident_id, request.get_json(silent=True), g.current_user))


@bp.post("/<int:incident_id>/notes")
@require_roles("Administrator", "Security Analyst")
def add_investigation_note(incident_id):
    return jsonify(IncidentService().add_note(incident_id, request.get_json(silent=True), g.current_user)), 201

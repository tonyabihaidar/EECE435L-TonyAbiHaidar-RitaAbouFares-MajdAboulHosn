"""The six Rita Abou Fares Threat Intelligence endpoints."""
from flask import Blueprint, jsonify, request

from app.common.errors import ApiError
from app.common.service_runtime import json_object, require_roles
from app.services.threats.service import SEARCH_FIELDS, ThreatService


bp = Blueprint("rita_threats", __name__, url_prefix="/RitaAbouFares/threats")


@bp.post("/feed/import")
@require_roles("Administrator")
def feed_import():
    """Import only the configured source; request-controlled URLs are rejected."""
    from app.services.threats.feed import import_feed
    json_object(request.get_json(silent=True), allowed=set())
    return jsonify(import_feed())


def query_filters(allow_search=False):
    """Reject unknown or repeated parameters rather than ignoring mistakes."""
    allowed = {"page", "page_size"} | (SEARCH_FIELDS if allow_search else set())
    if set(request.args) - allowed:
        raise ApiError(400, "Unknown query parameter")
    if any(len(values) != 1 for _, values in request.args.lists()):
        raise ApiError(400, "Query parameters must not be repeated")
    return {key: value for key, value in request.args.items() if key in SEARCH_FIELDS}


@bp.post("")
@require_roles("Administrator")
def create_threat():
    return jsonify(ThreatService().create(request.get_json(silent=True))), 201


@bp.get("")
@require_roles("Administrator", "Security Analyst", "Auditor")
def list_threats():
    """Return newest-first records and an explicit pagination envelope."""
    query_filters()
    return jsonify(ThreatService().page())


@bp.get("/search")
@require_roles("Administrator", "Security Analyst")
def search_threats():
    """AND exact type/severity with literal value/source substring filters.

    Auditors are denied search according to the service-specific matrix.
    This static route cannot be consumed as an integer threat ID.
    """
    return jsonify(ThreatService().page(query_filters(allow_search=True)))


@bp.get("/<int:threat_id>")
@require_roles("Administrator", "Security Analyst", "Auditor")
def get_threat(threat_id):
    return jsonify(ThreatService().get(threat_id))


@bp.put("/<int:threat_id>")
@require_roles("Administrator")
def update_threat(threat_id):
    """Update only description, severity, and source."""
    return jsonify(ThreatService().update(threat_id, request.get_json(silent=True)))


@bp.delete("/<int:threat_id>")
@require_roles("Administrator")
def delete_threat(threat_id):
    ThreatService().delete(threat_id)
    return jsonify({"message": "Threat deleted"})

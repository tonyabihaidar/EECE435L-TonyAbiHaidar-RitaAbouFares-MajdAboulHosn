"""The six name-prefixed, administrator/auditor report endpoints."""
from flask import Blueprint, jsonify

from app.common.service_runtime import require_roles
from app.services.reports.service import ReportsService


bp = Blueprint("rita_reports", __name__, url_prefix="/RitaAbouFares/reports")


@bp.get("/summary")
@require_roles("Administrator", "Auditor")
def summary_report():
    return jsonify(ReportsService().summary())


@bp.get("/incidents")
@require_roles("Administrator", "Auditor")
def incident_report():
    return jsonify(ReportsService().incidents())


@bp.get("/assets")
@require_roles("Administrator", "Auditor")
def asset_report():
    return jsonify(ReportsService().assets())


@bp.get("/threats")
@require_roles("Administrator", "Auditor")
def threat_report():
    return jsonify(ReportsService().threats())


@bp.get("/vulnerabilities")
@require_roles("Administrator", "Auditor")
def vulnerability_report():
    return jsonify(ReportsService().vulnerabilities())


@bp.get("/activity")
@require_roles("Administrator", "Auditor")
def activity_report():
    return jsonify(ReportsService().activity())

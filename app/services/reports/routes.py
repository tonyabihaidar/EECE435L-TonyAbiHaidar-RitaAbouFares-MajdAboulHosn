"""The six name-prefixed, administrator/auditor report endpoints."""
from flask import Blueprint, jsonify, request

from app.common.errors import ApiError
from app.common.service_runtime import require_roles
from app.services.reports.service import ReportsService


bp = Blueprint("rita_reports", __name__, url_prefix="/RitaAbouFares/reports")


@bp.get("/analytics")
@require_roles("Administrator", "Auditor")
def analytics_report():
    from app.services.reports.analytics import security_analytics
    if set(request.args) - {"days"} or len(request.args.getlist("days")) > 1:
        raise ApiError(400, "Only one days parameter is supported")
    days = request.args.get("days", "7")
    if len(days) > 2 or not days.isascii() or not days.isdecimal() or not 1 <= int(days) <= 90:
        raise ApiError(400, "days must be an integer between 1 and 90")
    return jsonify(security_analytics(int(days)))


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

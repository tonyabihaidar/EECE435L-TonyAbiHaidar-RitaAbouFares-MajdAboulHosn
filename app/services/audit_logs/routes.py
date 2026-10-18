"""Six public log APIs and authenticated internal ingestion (Rita Abou Fares)."""
from flask import Blueprint, jsonify, request

from app.common.errors import ApiError
from app.common.service_runtime import paginate, require_roles, require_service_token
from app.services.audit_logs.service import AuditLogService

bp = Blueprint("rita_audit_logs", __name__, url_prefix="/RitaAbouFares")


def parameters():
    if any(len(values) != 1 for _, values in request.args.lists()):
        raise ApiError(400, "Repeated query parameters are not supported")
    return request.args.to_dict()


@bp.post("/logs")
@require_roles("Administrator")
def create_log():
    record, _ = AuditLogService().create(request.get_json(silent=True))
    return jsonify(record), 201


@bp.get("/logs")
@require_roles("Administrator", "Auditor")
def list_logs():
    return jsonify(paginate(AuditLogService().all(parameters())))


@bp.get("/logs/search")
@require_roles("Administrator", "Auditor", "Security Analyst")
def search_logs():
    return jsonify(paginate(AuditLogService().search(parameters())))


@bp.get("/logs/user/<int:user_id>")
@require_roles("Administrator", "Auditor")
def logs_by_user(user_id):
    return jsonify(paginate(AuditLogService().by_user(user_id, parameters())))


@bp.get("/logs/<int:log_id>")
@require_roles("Administrator", "Auditor", "Security Analyst")
def get_log(log_id):
    return jsonify(AuditLogService().get(log_id))


@bp.delete("/logs/<int:log_id>")
@require_roles("Administrator")
def delete_log(log_id):
    AuditLogService().delete(log_id)
    return jsonify({"message": "Log deleted"}), 200


@bp.post("/internal/logs")
@require_service_token
def record_internal_event():
    # Ingestion never invokes auditing: retries must not generate audit loops.
    record, created = AuditLogService().create(request.get_json(silent=True), internal=True)
    return jsonify(record), 201 if created else 200

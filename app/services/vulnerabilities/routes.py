"""Six assignment APIs owned by Majd Aboul Hosn."""
from flask import Blueprint, jsonify, request

from app.common.errors import ApiError
from app.common.majd_paging import page_params, page_response
from app.common.service_runtime import require_roles
from app.services.vulnerabilities.service import VulnerabilityService

bp = Blueprint('majd_vulnerabilities', __name__, url_prefix='/MajdAboulHosn/vulnerabilities')


def filters(search=False):
    allowed = {'page', 'page_size'} | (VulnerabilityService().repo.FILTERS if search else set())
    if set(request.args) - allowed or any(len(v) != 1 for _, v in request.args.lists()):
        raise ApiError(400, 'Unknown or repeated query parameter')
    return {k: v for k, v in request.args.items() if k not in {'page', 'page_size'}}


@bp.post('')
@require_roles('Administrator')
def create_vulnerability():
    return jsonify(VulnerabilityService().create(request.get_json(silent=True))), 201


@bp.get('')
@require_roles('Administrator', 'Security Analyst', 'Auditor')
def list_vulnerabilities():
    return jsonify(page_response(*VulnerabilityService().page(filters(), page_params)))


@bp.get('/search')
@require_roles('Administrator', 'Security Analyst', 'Auditor')
def search_vulnerabilities():
    return jsonify(page_response(*VulnerabilityService().page(filters(True), page_params)))


@bp.get('/<int:record_id>')
@require_roles('Administrator', 'Security Analyst', 'Auditor')
def get_vulnerability(record_id):
    return jsonify(VulnerabilityService().get(record_id))


@bp.put('/<int:record_id>')
@require_roles('Administrator', 'Security Analyst')
def update_vulnerability(record_id):
    return jsonify(VulnerabilityService().update(record_id, request.get_json(silent=True)))


@bp.delete('/<int:record_id>')
@require_roles('Administrator')
def delete_vulnerability(record_id):
    VulnerabilityService().delete(record_id)
    return jsonify(message='Vulnerability deleted')

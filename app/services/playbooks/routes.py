"""Six public Service 9 APIs, Majd Aboul Hosn."""
from flask import Blueprint, jsonify, request
from app.common.errors import ApiError
from app.common.service_runtime import paginate, require_roles
from app.services.playbooks.repository import PlaybookRepository
from app.services.playbooks.recommendations import recommend
from app.services.playbooks.service import PlaybookService

bp = Blueprint('majd_playbooks',__name__,url_prefix='/MajdAboulHosn')


@bp.post('/playbooks')
@require_roles('Administrator')
def create_playbook():
    return jsonify(PlaybookService().create(request.get_json(silent=True))),201


@bp.get('/playbooks')
@require_roles('Administrator','Security Analyst','Auditor')
def list_playbooks():
    if set(request.args)-{'page','page_size'} or any(len(values)!=1 for _,values in request.args.lists()):
        raise ApiError(400,'Unknown or repeated query parameter')
    return jsonify(paginate(PlaybookService().list_all()))


@bp.post('/playbooks/recommendations')
@require_roles('Administrator','Security Analyst')
def recommend_response():
    """Sprint 2 enhancement: suggest playbooks and a response priority for an incident."""
    return jsonify(recommend(PlaybookRepository(),request.get_json(silent=True)))


@bp.get('/playbooks/<int:playbook_id>')
@require_roles('Administrator','Security Analyst','Auditor')
def get_playbook(playbook_id):
    return jsonify(PlaybookService().get(playbook_id))


@bp.post('/playbooks/<int:playbook_id>/actions')
@require_roles('Administrator','Security Analyst')
def add_action(playbook_id):
    return jsonify(PlaybookService().add_action(playbook_id,request.get_json(silent=True))),201


@bp.put('/actions/<int:action_id>/status')
@require_roles('Administrator','Security Analyst')
def update_action(action_id):
    return jsonify(PlaybookService().update_action(action_id,request.get_json(silent=True)))


@bp.delete('/playbooks/<int:playbook_id>')
@require_roles('Administrator')
def delete_playbook(playbook_id):
    PlaybookService().delete(playbook_id)
    return jsonify(message='Playbook deleted; action history retained')

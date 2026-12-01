"""Six public APIs and separate trusted event ingestion, Majd Aboul Hosn."""
from flask import Blueprint, jsonify, request

from app.common.errors import ApiError
from app.common.notification_delivery import trusted_notification_token
from app.common.majd_paging import page_params, page_response
from app.common.service_runtime import require_roles
from app.services.notifications.repository import NotificationRepository
from app.services.notifications.service import NotificationService

bp = Blueprint('majd_notifications',__name__,url_prefix='/MajdAboulHosn')


def filters(search=False):
    allowed = {'page','page_size'} | (NotificationRepository.FILTERS if search else set())
    if set(request.args)-allowed or any(len(values)!=1 for _,values in request.args.lists()):
        raise ApiError(400,'Unknown or repeated query parameter')
    return {key:value for key,value in request.args.items() if key not in ('page','page_size')}


@bp.post('/notifications')
@require_roles('Administrator')
def create_notification():
    return jsonify(NotificationService().create(request.get_json(silent=True))),201


@bp.get('/notifications/user/<int:user_id>')
@require_roles('Administrator','Security Analyst','Auditor','Regular User')
def user_notifications(user_id):
    filters()
    service = NotificationService()
    return jsonify(page_response(*service.page(service.user_filters(user_id), page_params)))


@bp.get('/notifications/search')
@require_roles('Administrator','Security Analyst','Auditor')
def search_notifications():
    service = NotificationService()
    return jsonify(page_response(*service.page(service.search_filters(filters(True)), page_params)))


@bp.get('/notifications/<int:record_id>')
@require_roles('Administrator','Security Analyst','Auditor','Regular User')
def get_notification(record_id):
    return jsonify(NotificationService().get(record_id))


@bp.put('/notifications/<int:record_id>/read')
@require_roles('Administrator','Security Analyst','Regular User')
def read_notification(record_id):
    data = None
    if request.get_data():
        data = request.get_json(silent=True)
        if data is None:
            raise ApiError(400,'Send an empty body or an empty JSON object')
    return jsonify(NotificationService().mark_read(record_id,data))


@bp.delete('/notifications/<int:record_id>')
@require_roles('Administrator')
def delete_notification(record_id):
    NotificationService().delete(record_id)
    return jsonify(message='Notification deleted')


@bp.post('/internal/notification-events')
@trusted_notification_token('NOTIFICATION_INGEST_TOKEN')
def ingest_event():
    record,created = NotificationService().ingest(request.get_json(silent=True))
    return jsonify(record),201 if created else 200

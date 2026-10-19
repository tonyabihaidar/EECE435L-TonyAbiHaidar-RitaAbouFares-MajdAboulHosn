"""Minimal internal recipient lookup and real identity/incident event hooks."""
from flask import Blueprint, jsonify, request, g

from app.common.errors import ApiError
from app.common.notification_delivery import notification_event, trusted_notification_token
from app.common.service_runtime import positive_id
from app.services.users.repository import UserRepository

bp = Blueprint('majd_internal_identity', __name__, url_prefix='/MajdAboulHosn/internal')


def public_user(row):
    return {key:row[key] for key in ('id','role','account_status')}


@bp.get('/users/<int:user_id>')
@trusted_notification_token('NOTIFICATION_IDENTITY_TOKEN')
def lookup_user(user_id):
    row = UserRepository().get_by_id(positive_id(user_id, 'user_id'))
    if row is None:
        raise ApiError(404, 'User not found')
    return jsonify(public_user(row))


@bp.get('/alert-recipients')
@trusted_notification_token('NOTIFICATION_IDENTITY_TOKEN')
def alert_recipients():
    return jsonify(items=[public_user(row) for row in UserRepository().list_all()
        if row['account_status']=='Active' and row['role'] in ('Administrator','Security Analyst')])


def install_majd_identity_integration(app):
    app.register_blueprint(bp)
    install_source_notification_events(app)


def install_source_notification_events(app):
    """Install successful account/incident hooks in their owning process."""
    @app.after_request
    def source_events(response):
        if not 200 <= response.status_code < 300:
            return response
        body = response.get_json(silent=True)
        if not isinstance(body, dict):
            return response
        if request.endpoint == 'users.register':
            # Inactive accounts do not receive a new-account notification.
            if body.get('account_status') == 'Active':
                notification_event('USER_CREATED', body['id'], user_id=body['id'])
        elif request.endpoint == 'incidents.assign_incident':
            notification_event('INCIDENT_ASSIGNED', body['id'], body['severity'], body['assigned_analyst_id'])
        elif request.endpoint == 'incidents.create_incident' and body.get('severity') == 'Critical':
            notification_event('CRITICAL_INCIDENT', body['id'], 'Critical')
        # Explicit header assignment avoids dependence on Flask hook registration order.
        if getattr(g, 'notification_delivery', None):
            response.headers['X-Notification-Delivery'] = g.notification_delivery
        return response

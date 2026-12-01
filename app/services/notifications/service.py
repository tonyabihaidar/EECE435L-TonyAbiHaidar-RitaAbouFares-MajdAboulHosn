"""Notification validation, ownership, identity lookup and event rules."""
import json
import re
import sqlite3
import time
from uuid import UUID

from flask import current_app, g

from app.common.errors import ApiError
from app.common.majd_breaker import breaker
from app.common.service_runtime import audit_event, json_object, parse_timestamp, positive_id, request_json, text, utcnow
from app.services.notifications.models import Notification
from app.services.notifications.repository import NotificationRepository

TYPES = {'Incident Assignment','Security Alert','System Notification','Threat Alert','Vulnerability Alert'}
SEVERITIES = {'Low','Medium','High','Critical'}
CREATE_FIELDS = {'user_id','title','message','notification_type','severity'}
EVENT_TYPES = {'INCIDENT_ASSIGNED':'Incident Assignment','CRITICAL_INCIDENT':'Security Alert',
    'CRITICAL_THREAT':'Threat Alert','CRITICAL_VULNERABILITY':'Vulnerability Alert','USER_CREATED':'System Notification'}


def choice(value, field, allowed):
    value = text(value,field,64)
    if value not in allowed:
        raise ApiError(400,f'Invalid {field}; choose one of: {", ".join(sorted(allowed))}')
    return value


def query_id(value):
    if not re.fullmatch(r'[0-9]{1,19}', value):
        raise ApiError(400,'user_id must be a positive integer')
    return positive_id(int(value),'user_id')


def identity_get(suffix, fallback=None):
    secret = current_app.config.get('NOTIFICATION_IDENTITY_TOKEN','')
    if not secret:
        raise ApiError(503,'Notification identity credential is not configured')
    # Sprint 2: behind the identity-lookup circuit breaker.
    return breaker('identity-lookup').call(request_json,'GET',
        current_app.config['NOTIFICATION_IDENTITY_URL'].rstrip('/')+suffix,
        headers={'X-Service-Token':secret},service='identity',fallback=fallback)


def cached_alert_recipients():
    """Breaker fallback: the last validated responder list, if recent enough."""
    entry = current_app.extensions.get('majd_alert_recipients')
    max_age = float(current_app.config.get('RECIPIENT_CACHE_SECONDS', 600))
    if entry and time.monotonic() - entry[0] <= max_age:
        return entry[1]
    return None


def valid_user(value, user_id=None):
    if (not isinstance(value,dict) or type(value.get('id')) is not int or value['id'] <= 0 or
        (user_id is not None and value['id'] != user_id) or
        value.get('role') not in ('Administrator','Security Analyst','Auditor','Regular User') or
        value.get('account_status') not in ('Active','Inactive','Suspended')):
        raise ApiError(502,'Identity returned an invalid recipient')
    return value


def lookup_user(user_id, active=False):
    user = valid_user(identity_get('/users/'+str(user_id)),user_id)
    if active and user['account_status'] != 'Active':
        raise ApiError(400,'Notification recipient must be active')
    return user


class NotificationService:
    def __init__(self, repo=None):
        self.repo = repo if repo is not None else NotificationRepository()

    @staticmethod
    def public(row):
        return Notification.from_row(row).to_dict()

    @staticmethod
    def owner():
        actor = g.current_user
        return actor['id'] if actor['role'] in ('Security Analyst','Regular User') else None

    @staticmethod
    def denied():
        audit_event('ACCESS_DENIED','Denied access to another user notification',severity='Warning')
        raise ApiError(403,'Only your own notifications are accessible')

    def get(self, record_id):
        record_id = positive_id(record_id)
        row = self.repo.get(record_id,self.owner())
        if row is None:
            # A uniform 404 avoids revealing whether another user's ID exists.
            if self.owner() is not None:
                audit_event('ACCESS_DENIED','Notification absent or not owned by caller',severity='Warning')
            raise ApiError(404,'Notification not found')
        return self.public(row)

    def create(self, data):
        json_object(data,allowed=CREATE_FIELDS,required=CREATE_FIELDS)
        record = dict(user_id=positive_id(data['user_id'],'user_id'),title=text(data['title'],'title',255),
            message=text(data['message'],'message',4096),notification_type=choice(data['notification_type'],'notification_type',TYPES),
            severity=choice(data['severity'],'severity',SEVERITIES),status='Unread',created_at=utcnow(),read_at=None,event_id=None)
        lookup_user(record['user_id'],active=True)
        try:
            row = self.repo.create(record)
        except sqlite3.IntegrityError:
            raise ApiError(409,'Notification recipient changed; verify the user and retry') from None
        audit_event('NOTIFICATION_CREATED',f"Created notification {row['id']}")
        return self.public(row)

    def by_user(self, user_id):
        return [self.public(row) for row in self.repo.list_all(self.user_filters(user_id))]

    def user_filters(self, user_id):
        user_id = positive_id(user_id,'user_id')
        owner = self.owner()
        if owner is not None and owner != user_id:
            self.denied()
        if owner is None:
            lookup_user(user_id)
        return {'user_id':user_id}

    def page(self, clean, paging):
        """Only the requested page from the database (Sprint 2 optimization)."""
        page, size = paging()
        rows, total = self.repo.page(clean, size, (page-1)*size)
        return [self.public(row) for row in rows], total, page, size

    def search(self, filters):
        return [self.public(row) for row in self.repo.list_all(self.search_filters(filters))]

    def search_filters(self, filters):
        clean = {}
        for key,value in filters.items():
            clean[key] = query_id(value) if key=='user_id' else choice(value,key,
                TYPES if key=='notification_type' else SEVERITIES if key=='severity' else {'Unread','Read'})
        owner = self.owner()
        if owner is not None:
            if 'user_id' in clean and clean['user_id'] != owner:
                self.denied()
            clean['user_id'] = owner
        return clean

    def mark_read(self, record_id, data):
        if data is not None:
            json_object(data,allowed=set())
        self.get(record_id)
        row, changed = self.repo.mark_read(record_id,utcnow(),self.owner())
        if row is None:
            raise ApiError(404,'Notification not found')
        if changed:
            audit_event('NOTIFICATION_READ',f'Marked notification {record_id} as read')
        return self.public(row)

    def delete(self, record_id):
        self.get(record_id)
        if not self.repo.delete(record_id):
            raise ApiError(404,'Notification not found')
        audit_event('NOTIFICATION_DELETED',f'Deleted notification {record_id}')

    def ingest(self, data):
        fields = {'event_id','kind','resource_id','severity','user_id','timestamp'}
        json_object(data,allowed=fields,required=fields)
        event_id = text(data['event_id'],'event_id',36)
        try:
            if str(UUID(event_id)) != event_id:
                raise ValueError()
        except ValueError:
            raise ApiError(400,'event_id must be a canonical UUID') from None
        kind = choice(data['kind'],'kind',EVENT_TYPES)
        resource_id = positive_id(data['resource_id'],'resource_id')
        severity = choice(data['severity'],'severity',SEVERITIES)
        stamp = parse_timestamp(data['timestamp'])
        if stamp > parse_timestamp(utcnow()):
            raise ApiError(400,'Event timestamp cannot be in the future')
        if kind.startswith('CRITICAL_') and (severity != 'Critical' or data['user_id'] is not None):
            raise ApiError(400,'Critical alerts require Critical severity and server-selected recipients')
        if kind in ('INCIDENT_ASSIGNED','USER_CREATED'):
            positive_id(data['user_id'],'user_id')
        if kind=='USER_CREATED' and (data['user_id'] != resource_id or severity != 'Low'):
            raise ApiError(400,'User-created event must identify its recipient and use Low severity')
        payload = json.dumps(data,sort_keys=True)
        receipt = self.repo.receipt(event_id)
        if receipt is not None:
            return self.acknowledge(receipt,payload),False
        if kind in ('INCIDENT_ASSIGNED','USER_CREATED'):
            recipient = lookup_user(data['user_id'],active=True)
            if kind=='INCIDENT_ASSIGNED' and recipient['role'] != 'Security Analyst':
                raise ApiError(400,'Assignment recipient must be an active Security Analyst')
            recipients = [recipient]
        else:
            result = identity_get('/alert-recipients', fallback=cached_alert_recipients)
            if not isinstance(result,dict) or not isinstance(result.get('items'),list):
                raise ApiError(502,'Invalid alert recipient collection')
            recipients = [valid_user(row) for row in result['items']]
            if len({r['id'] for r in recipients}) != len(recipients) or any(
                r['role'] not in ('Administrator','Security Analyst') or r['account_status']!='Active' for r in recipients):
                raise ApiError(502,'Invalid alert recipient collection')
            if not getattr(g,'majd_fallback',None):
                current_app.extensions['majd_alert_recipients'] = (time.monotonic(), result)
        label = EVENT_TYPES[kind]
        created_at = utcnow()
        records = [dict(user_id=r['id'],title=label,message=f'{label}: {kind} for resource {resource_id}.',
            notification_type=label,severity=severity,status='Unread',created_at=created_at,read_at=None,event_id=event_id)
            for r in recipients]
        try:
            receipt,created = self.repo.ingest(event_id,payload,records,created_at)
        except sqlite3.IntegrityError:
            raise ApiError(409,'Recipient changed during event delivery; retry after review') from None
        result = self.acknowledge(receipt,payload)
        if created:
            audit_event('NOTIFICATION_EVENT_CREATED',f'Created {len(records)} notifications for {kind} resource {resource_id}')
        return result,created

    @staticmethod
    def acknowledge(receipt,payload):
        if receipt['payload'] != payload:
            raise ApiError(409,'Event UUID already belongs to a different payload')
        return dict(event_id=receipt['event_id'],accepted=True,recipient_count=receipt['recipient_count'])

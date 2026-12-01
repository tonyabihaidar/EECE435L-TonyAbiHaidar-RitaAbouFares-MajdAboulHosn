"""Playbook validation, ordered workflow tracking, user lookup and auditing."""
import sqlite3
from flask import current_app, g

from app.common.errors import ApiError
from app.common.majd_breaker import breaker
from app.common.service_runtime import audit_event, json_object, parse_timestamp, positive_id, request_json, text, utcnow
from app.services.playbooks.models import Playbook, ResponseAction
from app.services.playbooks.repository import PlaybookRepository

SEVERITIES = {'Low','Medium','High','Critical'}
NEXT = {'Pending':'In Progress','In Progress':'Completed','Completed':None}
CREATE_FIELDS = {'name','description','incident_category','severity'}


def choice(value, field, allowed):
    value = text(value,field,64)
    if value not in allowed:
        raise ApiError(400,f'Invalid {field}; choose one of: {", ".join(sorted(allowed))}')
    return value


def validate_assignee(value):
    if value is None:
        return None
    user_id = positive_id(value,'assigned_user_id')
    secret = current_app.config.get('NOTIFICATION_IDENTITY_TOKEN','')
    if not secret:
        raise ApiError(503,'Internal identity credential is not configured')
    # Sprint 2: behind the identity-lookup circuit breaker; fails fast with 503 while open.
    user = breaker('identity-lookup').call(request_json,'GET',
        current_app.config['NOTIFICATION_IDENTITY_URL'].rstrip('/')+'/users/'+str(user_id),
        headers={'X-Service-Token':secret},service='identity')
    if (not isinstance(user,dict) or type(user.get('id')) is not int or user['id'] != user_id or
        user.get('role') not in ('Administrator','Security Analyst','Regular User','Auditor') or
        user.get('account_status') not in ('Active','Inactive','Suspended')):
        raise ApiError(502,'Identity returned an invalid assigned user')
    if user['account_status'] != 'Active':
        raise ApiError(400,'Assigned user must be active')
    return user_id


class PlaybookService:
    def __init__(self, repo=None):
        self.repo = repo if repo is not None else PlaybookRepository()

    def existing(self, record_id):
        row = self.repo.get(positive_id(record_id))
        if row is None:
            raise ApiError(404,'Playbook not found')
        return row

    def public_action(self, row):
        result = ResponseAction.from_row(row).to_dict()
        result['history'] = [dict(item) for item in self.repo.history(row['id'])]
        return result

    def get(self, record_id):
        result = Playbook.from_row(self.existing(record_id)).to_dict()
        # Sprint 2 optimization: one history query for the whole playbook instead of one per action.
        histories = self.repo.histories(record_id)
        result['actions'] = [dict(ResponseAction.from_row(row).to_dict(), history=histories.get(row['id'], []))
                             for row in self.repo.actions(record_id)]
        return result

    def list_all(self):
        return [Playbook.from_row(row).to_dict() for row in self.repo.list_all()]

    def create(self, data):
        json_object(data,allowed=CREATE_FIELDS,required=CREATE_FIELDS)
        record = dict(name=text(data['name'],'name',255),description=text(data['description'],'description',4096),
            incident_category=text(data['incident_category'],'incident_category',100),
            severity=choice(data['severity'],'severity',SEVERITIES),created_by=g.current_user['id'],created_at=utcnow())
        try:
            row = self.repo.create(record)
        except sqlite3.IntegrityError:
            raise ApiError(409,'Playbook violates database constraints; verify the creator still exists') from None
        audit_event('PLAYBOOK_CREATED',f"Created playbook {row['id']}")
        result = Playbook.from_row(row).to_dict()
        result['actions'] = []
        return result

    def add_action(self, playbook_id, data):
        self.existing(playbook_id)
        json_object(data,allowed={'action_description','step_number','assigned_user_id'},required={'action_description','step_number'})
        record = dict(action_description=text(data['action_description'],'action_description',4096),
            step_number=positive_id(data['step_number'],'step_number'),created_at=utcnow())
        record['assigned_user_id'] = validate_assignee(data.get('assigned_user_id'))
        try:
            row = self.repo.add_action(playbook_id,record,g.current_user['id'])
        except sqlite3.IntegrityError as exc:
            if 'UNIQUE' in str(exc).upper():
                raise ApiError(409,'Step number already exists in this playbook') from None
            raise ApiError(409,'Action violates database constraints; verify related users') from None
        audit_event('PLAYBOOK_ACTION_ADDED',f"Added action {row['id']} to playbook {playbook_id}")
        return self.public_action(row)

    def update_action(self, action_id, data):
        row = self.repo.action(positive_id(action_id,'action_id'))
        if row is None:
            raise ApiError(404,'Response action not found')
        json_object(data,allowed={'status','assigned_user_id','completed_at'})
        if not data:
            raise ApiError(400,'Non-empty JSON object required')
        clean = {}
        target = row['status']
        if 'status' in data:
            target = choice(data['status'],'status',NEXT)
            if target != row['status'] and NEXT[row['status']] != target:
                raise ApiError(400,f"Invalid transition from {row['status']} to {target}")
            clean['status'] = target
        if 'assigned_user_id' in data:
            clean['assigned_user_id'] = validate_assignee(data['assigned_user_id'])
        now = utcnow()
        if 'completed_at' in data:
            if target != 'Completed':
                raise ApiError(400,'completed_at is only valid for Completed actions')
            stamp = parse_timestamp(data['completed_at'],'completed_at')
            if not parse_timestamp(row['created_at']) <= stamp <= parse_timestamp(now):
                raise ApiError(400,'completed_at must be between action creation and now')
            clean['completed_at'] = stamp.isoformat(timespec='microseconds').replace('+00:00','Z')
        elif target == 'Completed' and row['status'] != 'Completed':
            clean['completed_at'] = now
        clean = {key:value for key,value in clean.items() if value != row[key]}
        if not clean:
            return self.public_action(row)
        try:
            updated = self.repo.update_action(action_id,clean,row,g.current_user['id'],now)
        except sqlite3.IntegrityError:
            raise ApiError(409,'Action violates database constraints; verify related users') from None
        audit_event('PLAYBOOK_ACTION_UPDATED',f"Updated action {action_id} in playbook {row['playbook_id']}")
        return self.public_action(updated)

    def delete(self, playbook_id):
        self.existing(playbook_id)
        if not self.repo.delete(playbook_id,utcnow()):
            raise ApiError(404,'Playbook not found')
        audit_event('PLAYBOOK_DELETED',f'Deleted playbook {playbook_id}; action history retained')

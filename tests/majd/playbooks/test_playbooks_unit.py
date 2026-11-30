"""Service 9 (Playbooks) unit tests - Majd Aboul Hosn, Sprint 2.

These tests exercise PlaybookService's workflow rules and the assignee check
directly. The repository is an in-memory fake and the Identity lookup is
patched, so no database file or other service is involved.
"""
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from flask import g

from app.common.errors import ApiError
from app.services.playbooks import create_app
from app.services.playbooks import service as svc
from app.services.playbooks.service import NEXT, PlaybookService, validate_assignee

CREATED = '2026-01-01T00:00:00.000000Z'
STATUSES = list(NEXT)


class FakeRepository:
    """In-memory stand-in for PlaybookRepository."""

    def __init__(self):
        self.playbooks, self.action_rows, self.updates = {}, {}, []
        self.fail_create = self.fail_update = self.vanish = False

    def seed_playbook(self, **changes):
        row = dict(id=len(self.playbooks) + 1, name='Phishing response', description='Unit test playbook',
                   incident_category='Phishing', severity='High', created_by=1, created_at=CREATED, deleted_at=None)
        row.update(changes)
        self.playbooks[row['id']] = row
        return dict(row)

    def seed_action(self, playbook_id, **changes):
        row = dict(id=len(self.action_rows) + 1, playbook_id=playbook_id, action_description='Isolate the host',
                   step_number=len(self.action_rows) + 1, status='Pending', assigned_user_id=None,
                   completed_at=None, created_at=CREATED, revision=0)
        row.update(changes)
        self.action_rows[row['id']] = row
        return dict(row)

    def get(self, record_id):
        row = self.playbooks.get(record_id)
        return dict(row) if row and row['deleted_at'] is None else None

    def list_all(self):
        return [dict(r) for r in self.playbooks.values() if r['deleted_at'] is None]

    def create(self, record):
        if self.fail_create:
            raise sqlite3.IntegrityError('FOREIGN KEY constraint failed')
        return self.seed_playbook(**record)

    def actions(self, playbook_id):
        return sorted((dict(r) for r in self.action_rows.values() if r['playbook_id'] == playbook_id),
                      key=lambda r: r['step_number'])

    def action(self, action_id):
        row = self.action_rows.get(action_id)
        return dict(row) if row and self.get(row['playbook_id']) else None

    def history(self, action_id):
        return []

    def histories(self, playbook_id):
        return {}

    def update_action(self, action_id, clean, previous, actor, stamp):
        if self.fail_update:
            raise sqlite3.IntegrityError('FOREIGN KEY constraint failed')
        self.updates.append((action_id, dict(clean), actor))
        row = self.action_rows[action_id]
        row.update(clean, revision=row['revision'] + 1)
        return dict(row)

    def delete(self, playbook_id, stamp):
        if self.vanish:
            return False
        self.playbooks[playbook_id]['deleted_at'] = stamp
        return True


@pytest.fixture
def ctx(tmp_path):
    """A Service 9 request context with a Security Analyst caller and a fake repository."""
    events = []
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'unit.db'),
                      'AUDIT_OUTBOX': str(tmp_path / 'audit-outbox.db'), 'AUDIT_SENDER': events.append,
                      'NOTIFICATION_IDENTITY_TOKEN': 'unit-identity-token'})
    repo = FakeRepository()
    with app.test_request_context():
        g.current_user = {'id': 2, 'role': 'Security Analyst'}
        yield SimpleNamespace(app=app, repo=repo, service=PlaybookService(repo), events=events)


@pytest.fixture
def action(ctx):
    playbook = ctx.repo.seed_playbook()
    return ctx.repo.seed_action(playbook['id'])


def identity(user_id, role='Security Analyst', status='Active'):
    return {'id': user_id, 'role': role, 'account_status': status}


def actions(events):
    return [item['action'] for item in events]


# ---------- assignee check ----------

def test_no_assignee_needs_no_lookup(ctx):
    with patch.object(svc, 'request_json') as lookup:
        assert validate_assignee(None) is None
    lookup.assert_not_called()


def test_active_assignee_is_accepted(ctx):
    with patch.object(svc, 'request_json', return_value=identity(3, 'Regular User')) as lookup:
        assert validate_assignee(3) == 3
    assert lookup.call_args.kwargs['headers'] == {'X-Service-Token': 'unit-identity-token'}


@pytest.mark.parametrize('value', [0, -1, True, '3', 3.0])
def test_assignee_id_must_be_a_positive_integer(ctx, value):
    with pytest.raises(ApiError) as error:
        validate_assignee(value)
    assert error.value.status == 400


@pytest.mark.parametrize('answer,status', [(identity(3, status='Suspended'), 400), (identity(4), 502),
                                           (identity(3, role='Root'), 502), ([], 502)])
def test_assignee_identity_answers(ctx, answer, status):
    with patch.object(svc, 'request_json', return_value=answer):
        with pytest.raises(ApiError) as error:
            validate_assignee(3)
    assert error.value.status == status


def test_assignee_lookup_needs_its_service_credential(ctx):
    ctx.app.config['NOTIFICATION_IDENTITY_TOKEN'] = ''
    with pytest.raises(ApiError) as error:
        validate_assignee(3)
    assert error.value.status == 503


# ---------- action workflow ----------

@pytest.mark.parametrize('current', STATUSES)
@pytest.mark.parametrize('target', STATUSES)
def test_actions_move_one_step_forward_only(ctx, current, target):
    playbook = ctx.repo.seed_playbook()
    item = ctx.repo.seed_action(playbook['id'], status=current,
                                completed_at=CREATED if current == 'Completed' else None)
    if target == current:
        assert ctx.service.update_action(item['id'], {'status': target})['status'] == current
        assert ctx.repo.updates == [] and ctx.events == []
    elif NEXT[current] == target:
        assert ctx.service.update_action(item['id'], {'status': target})['status'] == target
        assert actions(ctx.events) == ['PLAYBOOK_ACTION_UPDATED']
    else:
        with pytest.raises(ApiError, match='Invalid transition') as error:
            ctx.service.update_action(item['id'], {'status': target})
        assert error.value.status == 400 and ctx.repo.updates == []


def test_completion_records_the_completing_user_and_time(ctx, action):
    ctx.repo.action_rows[action['id']]['status'] = 'In Progress'
    result = ctx.service.update_action(action['id'], {'status': 'Completed'})
    assert result['completed_at'] > CREATED
    assert ctx.repo.updates[-1][2] == 2  # g.current_user is recorded as the actor


def test_completion_date_only_with_completed_status(ctx, action):
    with pytest.raises(ApiError, match='only valid for Completed'):
        ctx.service.update_action(action['id'], {'completed_at': '2026-02-01T00:00:00Z'})


@pytest.mark.parametrize('stamp', ['2025-12-31T00:00:00Z', '2999-01-01T00:00:00Z', '2026-02-01 10:00'])
def test_completion_date_must_be_after_creation_and_not_future(ctx, action, stamp):
    ctx.repo.action_rows[action['id']]['status'] = 'In Progress'
    with pytest.raises(ApiError) as error:
        ctx.service.update_action(action['id'], {'status': 'Completed', 'completed_at': stamp})
    assert error.value.status == 400


@pytest.mark.parametrize('body,message', [(None, 'JSON object required'), ({}, 'Non-empty'),
                                          ({'step_number': 2}, 'Unknown fields'),
                                          ({'status': 'Done'}, 'Invalid status')])
def test_update_body_validation(ctx, action, body, message):
    with pytest.raises(ApiError, match=message):
        ctx.service.update_action(action['id'], body)


def test_missing_or_deleted_playbook_action_is_not_found(ctx, action):
    with pytest.raises(ApiError) as error:
        ctx.service.update_action(999, {'status': 'In Progress'})
    assert error.value.status == 404
    ctx.repo.playbooks[action['playbook_id']]['deleted_at'] = CREATED
    with pytest.raises(ApiError) as error:
        ctx.service.update_action(action['id'], {'status': 'In Progress'})
    assert error.value.status == 404


def test_assignment_change_is_saved(ctx, action):
    with patch.object(svc, 'request_json', return_value=identity(5)):
        result = ctx.service.update_action(action['id'], {'assigned_user_id': 5})
    assert result['assigned_user_id'] == 5 and ctx.repo.updates[-1][1] == {'assigned_user_id': 5}


def test_update_constraint_failure_is_conflict(ctx, action):
    ctx.repo.fail_update = True
    with pytest.raises(ApiError) as error:
        ctx.service.update_action(action['id'], {'status': 'In Progress'})
    assert error.value.status == 409 and ctx.events == []


def test_playbook_detail_lists_actions_in_step_order(ctx):
    playbook = ctx.repo.seed_playbook()
    ctx.repo.seed_action(playbook['id'], step_number=3, action_description='Restore')
    ctx.repo.seed_action(playbook['id'], step_number=1, action_description='Contain')
    steps = [a['step_number'] for a in ctx.service.get(playbook['id'])['actions']]
    assert steps == [1, 3]


# ---------- playbooks ----------

@pytest.fixture
def new_playbook():
    return dict(name='Ransomware', description='Contain, eradicate, recover',
                incident_category='Malware', severity='Critical')


def test_create_records_the_creator(ctx, new_playbook):
    result = ctx.service.create(new_playbook)
    assert result['created_by'] == 2 and result['actions'] == []
    assert actions(ctx.events) == ['PLAYBOOK_CREATED']


@pytest.mark.parametrize('changes', [{'severity': 'Extreme'}, {'name': ''}, {'incident_category': 'x' * 101},
                                     {'created_by': 9}])
def test_create_validation(ctx, new_playbook, changes):
    new_playbook.update(changes)
    with pytest.raises(ApiError) as error:
        ctx.service.create(new_playbook)
    assert error.value.status == 400 and ctx.repo.playbooks == {}


def test_create_constraint_failure_is_conflict(ctx, new_playbook):
    ctx.repo.fail_create = True
    with pytest.raises(ApiError) as error:
        ctx.service.create(new_playbook)
    assert error.value.status == 409


def test_delete_is_soft_and_audited(ctx):
    playbook = ctx.repo.seed_playbook()
    ctx.service.delete(playbook['id'])
    assert ctx.repo.playbooks[playbook['id']]['deleted_at'] is not None
    assert ctx.service.list_all() == [] and actions(ctx.events) == ['PLAYBOOK_DELETED']


def test_delete_race_reports_not_found(ctx):
    playbook = ctx.repo.seed_playbook()
    ctx.repo.vanish = True
    with pytest.raises(ApiError) as error:
        ctx.service.delete(playbook['id'])
    assert error.value.status == 404 and ctx.events == []

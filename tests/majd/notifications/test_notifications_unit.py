"""Service 8 (Notifications) unit tests - Majd Aboul Hosn, Sprint 2.

These tests exercise the validation helpers, ownership rules and event-ingestion
rules of NotificationService directly. The repository is an in-memory fake and
the Identity lookups are patched, so no database file or other service is used.
"""
from contextlib import closing
import json
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from flask import g

from app.common.errors import ApiError
from app.services.notifications import create_app
from app.services.notifications import service as svc
from app.services.notifications.repository import NotificationRepository
from app.services.notifications.service import NotificationService, query_id, valid_user

CREATED = '2026-01-01T00:00:00.000000Z'
ROLE_IDS = {'Administrator': 1, 'Security Analyst': 2, 'Auditor': 3, 'Regular User': 4}


class FakeRepository:
    """In-memory stand-in for NotificationRepository."""
    FILTERS = NotificationRepository.FILTERS

    def __init__(self):
        self.rows, self.receipts, self.next_id = {}, {}, 1
        self.fail_create = self.fail_ingest = self.vanish = False
        self.last_filters = None

    def seed(self, **changes):
        row = dict(id=self.next_id, user_id=ROLE_IDS['Security Analyst'], title='Seeded', message='Unit test',
                   notification_type='Security Alert', severity='High', status='Unread',
                   created_at=CREATED, read_at=None, event_id=None)
        row.update(changes)
        self.rows[row['id']] = row
        self.next_id += 1
        return dict(row)

    def get(self, record_id, owner=None):
        row = self.rows.get(record_id)
        return dict(row) if row and (owner is None or row['user_id'] == owner) else None

    def create(self, record):
        if self.fail_create:
            raise sqlite3.IntegrityError('FOREIGN KEY constraint failed')
        return self.seed(**record)

    def list_all(self, filters):
        self.last_filters = filters
        return [dict(r) for r in self.rows.values() if all(r[k] == v for k, v in filters.items())]

    def mark_read(self, record_id, stamp, owner=None):
        if self.vanish:
            return None, False
        row = self.rows[record_id]
        changed = row['status'] == 'Unread'
        if changed:
            row.update(status='Read', read_at=stamp)
        return dict(row), changed

    def delete(self, record_id):
        return False if self.vanish else self.rows.pop(record_id, None) is not None

    def receipt(self, event_id):
        return self.receipts.get(event_id)

    def ingest(self, event_id, payload, records, stamp):
        if self.fail_ingest:
            raise sqlite3.IntegrityError('FOREIGN KEY constraint failed')
        self.receipts[event_id] = dict(event_id=event_id, payload=payload,
                                       recipient_count=len(records), received_at=stamp)
        for record in records:
            self.seed(**record)
        return self.receipts[event_id], True


def user(user_id, role='Security Analyst', status='Active'):
    return {'id': user_id, 'role': role, 'account_status': status}


@pytest.fixture
def make_ctx(tmp_path):
    """Build a Service 8 request context for a caller with the given role."""
    events = []
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'unit.db'),
                      'AUDIT_OUTBOX': str(tmp_path / 'audit-outbox.db'), 'AUDIT_SENDER': events.append,
                      'NOTIFICATION_IDENTITY_TOKEN': 'unit-identity-token'})
    contexts = []

    def build(role='Administrator'):
        context = app.test_request_context()
        context.push()
        contexts.append(context)
        g.current_user = {'id': ROLE_IDS[role], 'role': role}
        repo = FakeRepository()
        return SimpleNamespace(app=app, repo=repo, service=NotificationService(repo), events=events)
    yield build
    for context in reversed(contexts):
        context.pop()


@pytest.fixture
def admin(make_ctx):
    return make_ctx('Administrator')


def event(**changes):
    data = dict(event_id=str(uuid4()), kind='CRITICAL_VULNERABILITY', resource_id=5,
                severity='Critical', user_id=None, timestamp='2026-01-02T00:00:00Z')
    data.update(changes)
    return data


def actions(events):
    return [item['action'] for item in events]


# ---------- helpers ----------

@pytest.mark.parametrize('value,expected', [('1', 1), ('42', 42), ('9223372036854775807', (1 << 63) - 1)])
def test_query_id_accepts_positive_integers(value, expected):
    assert query_id(value) == expected


@pytest.mark.parametrize('value', ['abc', '0', '-1', '1.5', ' 7', '99999999999999999999', ''])
def test_query_id_rejects_everything_else(value):
    with pytest.raises(ApiError) as error:
        query_id(value)
    assert error.value.status == 400


def test_valid_user_accepts_identity_record():
    assert valid_user(user(7), 7) == user(7)


@pytest.mark.parametrize('record', [None, [], {'id': True, 'role': 'Auditor', 'account_status': 'Active'},
                                    user(8), user(7, role='Root'), user(7, status='Deleted'),
                                    {'id': 7, 'role': 'Auditor'}])
def test_valid_user_rejects_malformed_identity_answers(record):
    with pytest.raises(ApiError) as error:
        valid_user(record, 7)
    assert error.value.status == 502


def test_identity_lookup_needs_its_service_credential(admin):
    admin.app.config['NOTIFICATION_IDENTITY_TOKEN'] = ''
    with pytest.raises(ApiError) as error:
        svc.identity_get('/users/1')
    assert error.value.status == 503


def test_inactive_recipient_is_rejected_when_activity_required(admin):
    with patch.object(svc, 'identity_get', return_value=user(7, status='Suspended')):
        assert svc.lookup_user(7)['account_status'] == 'Suspended'
        with pytest.raises(ApiError, match='must be active'):
            svc.lookup_user(7, active=True)


# ---------- ownership ----------

@pytest.mark.parametrize('role,owner', [('Administrator', None), ('Auditor', None),
                                        ('Security Analyst', 2), ('Regular User', 4)])
def test_owner_scope_by_role(make_ctx, role, owner):
    make_ctx(role)
    assert NotificationService.owner() == owner


@pytest.mark.parametrize('role', ['Security Analyst', 'Regular User'])
def test_personal_roles_cannot_list_another_users_notifications(make_ctx, role):
    ctx = make_ctx(role)
    with pytest.raises(ApiError) as error:
        ctx.service.by_user(1)
    assert error.value.status == 403 and actions(ctx.events) == ['ACCESS_DENIED']


def test_personal_role_lists_own_without_identity_lookup(make_ctx):
    ctx = make_ctx('Regular User')
    ctx.repo.seed(user_id=4)
    ctx.repo.seed(user_id=2)
    with patch.object(svc, 'identity_get') as identity:
        result = ctx.service.by_user(4)
    identity.assert_not_called()
    assert [item['user_id'] for item in result] == [4]


def test_admin_listing_checks_the_user_exists(admin):
    with patch.object(svc, 'identity_get', side_effect=ApiError(404, 'identity resource not found')):
        with pytest.raises(ApiError) as error:
            admin.service.by_user(77)
    assert error.value.status == 404


def test_analyst_search_is_forced_to_own_notifications(make_ctx):
    ctx = make_ctx('Security Analyst')
    ctx.service.search({'severity': 'High'})
    assert ctx.repo.last_filters == {'severity': 'High', 'user_id': 2}
    with pytest.raises(ApiError) as error:
        ctx.service.search({'user_id': '1'})
    assert error.value.status == 403


@pytest.mark.parametrize('filters', [{'status': 'Archived'}, {'severity': 'Severe'},
                                     {'notification_type': 'Email'}, {'user_id': 'me'}])
def test_search_rejects_bad_filters(admin, filters):
    with pytest.raises(ApiError) as error:
        admin.service.search(filters)
    assert error.value.status == 400


def test_someone_elses_notification_looks_missing(make_ctx):
    ctx = make_ctx('Regular User')
    other = ctx.repo.seed(user_id=2)
    with pytest.raises(ApiError) as error:
        ctx.service.get(other['id'])
    assert error.value.status == 404 and actions(ctx.events) == ['ACCESS_DENIED']


# ---------- read and delete ----------

def test_mark_read_is_audited_once(make_ctx):
    ctx = make_ctx('Security Analyst')
    item = ctx.repo.seed(user_id=2)
    first = ctx.service.mark_read(item['id'], None)
    second = ctx.service.mark_read(item['id'], {})
    assert first['status'] == second['status'] == 'Read' and first['read_at'] == second['read_at']
    assert actions(ctx.events) == ['NOTIFICATION_READ']


def test_mark_read_rejects_a_body_with_fields(admin):
    item = admin.repo.seed()
    with pytest.raises(ApiError, match='Unknown fields: read_at'):
        admin.service.mark_read(item['id'], {'read_at': CREATED})


def test_mark_read_and_delete_races_report_not_found(admin):
    item = admin.repo.seed()
    admin.repo.vanish = True
    for operation in (lambda: admin.service.mark_read(item['id'], None),
                      lambda: admin.service.delete(item['id'])):
        with pytest.raises(ApiError) as error:
            operation()
        assert error.value.status == 404
    assert admin.events == []


# ---------- creation ----------

@pytest.fixture
def new_notification():
    return dict(user_id=2, title='Patch window', message='Apply the update tonight',
                notification_type='System Notification', severity='Medium')


def test_create_checks_recipient_and_audits(admin, new_notification):
    with patch.object(svc, 'identity_get', return_value=user(2)) as identity:
        result = admin.service.create(new_notification)
    identity.assert_called_once_with('/users/2')
    assert result['status'] == 'Unread' and result['read_at'] is None
    assert actions(admin.events) == ['NOTIFICATION_CREATED']


@pytest.mark.parametrize('changes,status', [({'notification_type': 'Email'}, 400), ({'severity': 'low'}, 400),
                                            ({'user_id': 0}, 400), ({'title': ''}, 400), ({'extra': 1}, 400)])
def test_create_validation(admin, new_notification, changes, status):
    new_notification.update(changes)
    with pytest.raises(ApiError) as error:
        admin.service.create(new_notification)
    assert error.value.status == status and admin.repo.rows == {}


def test_create_recipient_removed_meanwhile_is_conflict(admin, new_notification):
    admin.repo.fail_create = True
    with patch.object(svc, 'identity_get', return_value=user(2)):
        with pytest.raises(ApiError) as error:
            admin.service.create(new_notification)
    assert error.value.status == 409


# ---------- event ingestion ----------

def recipients(*users):
    return {'items': list(users)}


def test_critical_event_fans_out_to_responders(admin):
    data = event()
    with patch.object(svc, 'identity_get', return_value=recipients(user(1, 'Administrator'), user(2))):
        result, created = admin.service.ingest(data)
    assert created and result == {'event_id': data['event_id'], 'accepted': True, 'recipient_count': 2}
    assert sorted(r['user_id'] for r in admin.repo.rows.values()) == [1, 2]
    assert {r['notification_type'] for r in admin.repo.rows.values()} == {'Vulnerability Alert'}


def test_replayed_event_is_acknowledged_without_duplicates(admin):
    data = event()
    with patch.object(svc, 'identity_get', return_value=recipients(user(2))) as identity:
        admin.service.ingest(data)
        result, created = admin.service.ingest(dict(data))
    assert not created and result['recipient_count'] == 1
    assert identity.call_count == 1 and len(admin.repo.rows) == 1


def test_reused_event_id_with_different_payload_is_conflict(admin):
    data = event()
    with patch.object(svc, 'identity_get', return_value=recipients(user(2))):
        admin.service.ingest(data)
    with pytest.raises(ApiError) as error:
        admin.service.ingest(dict(data, resource_id=6))
    assert error.value.status == 409


@pytest.mark.parametrize('changes,message', [
    ({'event_id': 'not-a-uuid'}, 'canonical UUID'),
    ({'event_id': str(uuid4()).upper()}, 'canonical UUID'),
    ({'kind': 'PASSWORD_RESET'}, 'Invalid kind'),
    ({'timestamp': '2999-01-01T00:00:00Z'}, 'future'),
    ({'user_id': 2}, 'server-selected recipients'),
    ({'severity': 'High'}, 'Critical severity'),
    ({'kind': 'USER_CREATED', 'severity': 'Low', 'user_id': 9}, 'identify its recipient'),
    ({'kind': 'INCIDENT_ASSIGNED', 'severity': 'High', 'user_id': 0}, 'user_id'),
])
def test_invalid_events_are_rejected_before_any_lookup(admin, changes, message):
    with patch.object(svc, 'identity_get') as identity:
        with pytest.raises(ApiError, match=message) as error:
            admin.service.ingest(event(**changes))
    assert error.value.status == 400
    identity.assert_not_called()


def test_assignment_must_target_an_analyst(admin):
    data = event(kind='INCIDENT_ASSIGNED', severity='High', user_id=4)
    with patch.object(svc, 'identity_get', return_value=user(4, 'Regular User')):
        with pytest.raises(ApiError, match='active Security Analyst'):
            admin.service.ingest(data)


@pytest.mark.parametrize('answer', [[], {'items': 'all'},
                                    recipients(user(2), user(2)),
                                    recipients(user(4, 'Regular User')),
                                    recipients(user(2, status='Inactive'))])
def test_untrustworthy_recipient_lists_are_rejected(admin, answer):
    with patch.object(svc, 'identity_get', return_value=answer):
        with pytest.raises(ApiError) as error:
            admin.service.ingest(event())
    assert error.value.status == 502 and admin.repo.rows == {}


def test_recipient_removed_during_ingest_is_conflict(admin):
    admin.repo.fail_ingest = True
    with patch.object(svc, 'identity_get', return_value=recipients(user(2))):
        with pytest.raises(ApiError) as error:
            admin.service.ingest(event())
    assert error.value.status == 409 and admin.events == []


def test_receipt_stores_the_canonical_payload(admin):
    data = event()
    with patch.object(svc, 'identity_get', return_value=recipients(user(2))):
        admin.service.ingest(data)
    assert admin.repo.receipts[data['event_id']]['payload'] == json.dumps(data, sort_keys=True)


def test_repository_refuses_unsupported_filters():
    with closing(sqlite3.connect(':memory:')) as db:
        with pytest.raises(ValueError):
            NotificationRepository(db=db).list_all({'title': 'x'})
        with pytest.raises(ValueError):
            NotificationRepository(db=db).page({'title': 'x'}, 10, 0)


def test_repository_page_matches_the_full_list():
    with closing(sqlite3.connect(':memory:')) as db:
        db.row_factory = sqlite3.Row
        db.execute('CREATE TABLE notifications(id INTEGER PRIMARY KEY, user_id INTEGER, status TEXT, created_at TEXT)')
        db.executemany('INSERT INTO notifications VALUES(?,?,?,?)',
                       [(i, 2 if i % 3 else 4, 'Unread', f'2026-01-{1 + i % 4:02d}') for i in range(1, 30)])
        repo = NotificationRepository(db=db)
        everything = [row['id'] for row in repo.list_all({'user_id': 2})]
        rows, total = repo.page({'user_id': 2}, 4, 8)
        assert total == len(everything) and [row['id'] for row in rows] == everything[8:12]

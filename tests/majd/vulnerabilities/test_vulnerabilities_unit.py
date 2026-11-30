"""Service 7 (Vulnerabilities) unit tests - Majd Aboul Hosn, Sprint 2.

These tests exercise the validation helpers and VulnerabilityService business
rules directly. The repository is replaced by an in-memory fake and the Assets
HTTP call is patched, so no database file or other service is involved.
"""
from contextlib import closing
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from flask import g

from app.common.errors import ApiError
from app.services.vulnerabilities import create_app
from app.services.vulnerabilities import service as svc
from app.services.vulnerabilities.repository import VulnerabilityRepository
from app.services.vulnerabilities.service import NEXT, VulnerabilityService, choice, cve, score

CREATED = '2026-01-01T00:00:00.000000Z'
STATUSES = list(NEXT)


class FakeRepository:
    """In-memory stand-in for VulnerabilityRepository."""
    FILTERS = VulnerabilityRepository.FILTERS
    UPDATABLE = VulnerabilityRepository.UPDATABLE

    def __init__(self):
        self.rows, self.next_id = {}, 1
        self.fail_create = self.stale = self.vanish_on_delete = False
        self.last_filters = None

    def seed(self, **changes):
        row = dict(id=self.next_id, title='Seeded finding', description='Unit test record',
                   cve_id='CVE-2021-44228', cvss_score=9.8, severity='High', asset_id=1,
                   discovery_source='Unit test', status='Open', created_at=CREATED, resolved_at=None)
        row.update(changes)
        self.rows[row['id']] = row
        self.next_id += 1
        return dict(row)

    def get(self, record_id):
        row = self.rows.get(record_id)
        return dict(row) if row else None

    def create(self, record):
        if self.fail_create:
            raise sqlite3.IntegrityError('FOREIGN KEY constraint failed')
        return self.seed(**record)

    def list_all(self, filters):
        self.last_filters = filters
        return [dict(r) for r in self.rows.values() if all(r[k] == v for k, v in filters.items())]

    def update(self, record_id, changes, previous):
        if self.stale:
            return None
        self.rows[record_id].update(changes)
        return dict(self.rows[record_id])

    def delete(self, record_id):
        if self.vanish_on_delete:
            return False
        return self.rows.pop(record_id, None) is not None


@pytest.fixture
def ctx(tmp_path):
    """A Service 7 app and request context with an Administrator caller and a fake repository."""
    events = []
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'unit.db'),
                      'AUDIT_OUTBOX': str(tmp_path / 'audit-outbox.db'), 'AUDIT_SENDER': events.append,
                      'SERVICE_URLS': {'assets': 'http://assets.test/TonyAbiHaidar/assets'}})
    repo = FakeRepository()
    with app.test_request_context(headers={'Authorization': 'Bearer unit-token'}):
        g.current_user = {'id': 1, 'role': 'Administrator'}
        yield SimpleNamespace(app=app, repo=repo, service=VulnerabilityService(repo), events=events)


@pytest.fixture
def new_finding():
    return dict(title='  Log4Shell on lab server ', description='Found by the unit test',
                cve_id='cve-2021-44228', cvss_score=10, severity='Critical',
                asset_id=1, discovery_source='Unit test scanner')


def actions(events):
    return [event['action'] for event in events]


# ---------- validation helpers ----------

def test_cve_is_trimmed_and_uppercased():
    assert cve('  cve-2021-44228 ') == 'CVE-2021-44228'


@pytest.mark.parametrize('value', ['', '   ', 'CVE-21-1234', 'CVE-2021-123', 'CVE-2021-1234x',
                                   'XYZ-2021-1234', None, 2021, ['CVE-2021-44228']])
def test_cve_rejects_malformed_identifiers(value):
    with pytest.raises(ApiError) as error:
        cve(value)
    assert error.value.status == 400


@pytest.mark.parametrize('value,expected', [(0, 0.0), (10, 10.0), (7.5, 7.5), (0.1, 0.1)])
def test_score_accepts_the_cvss_range_as_float(value, expected):
    result = score(value)
    assert result == expected and type(result) is float


@pytest.mark.parametrize('value', [-0.1, 10.01, True, False, '9', None, float('nan'), float('inf')])
def test_score_rejects_out_of_range_and_non_numbers(value):
    with pytest.raises(ApiError, match='cvss_score'):
        score(value)


@pytest.mark.parametrize('value', ['critical', 'Urgent', '', None])
def test_choice_only_accepts_listed_values(value):
    with pytest.raises(ApiError) as error:
        choice(value, 'severity', svc.SEVERITIES)
    assert error.value.status == 400


# ---------- lifecycle rules ----------

@pytest.mark.parametrize('current', STATUSES)
@pytest.mark.parametrize('target', STATUSES)
def test_only_the_next_status_is_accepted(ctx, current, target):
    resolved = CREATED if current in ('Resolved', 'Closed') else None
    item = ctx.repo.seed(status=current, resolved_at=resolved)
    if NEXT[current] == target:
        assert ctx.service.update(item['id'], {'status': target})['status'] == target
    else:
        with pytest.raises(ApiError, match='Invalid transition') as error:
            ctx.service.update(item['id'], {'status': target})
        assert error.value.status == 400
        assert ctx.repo.get(item['id'])['status'] == current


def test_resolving_sets_the_resolution_date_automatically(ctx):
    item = ctx.repo.seed(status='In Progress')
    result = ctx.service.update(item['id'], {'status': 'Resolved'})
    assert result['resolved_at'] is not None and result['resolved_at'] > CREATED


def test_resolution_date_is_rejected_before_resolution(ctx):
    item = ctx.repo.seed(status='Open')
    with pytest.raises(ApiError, match='only valid for Resolved or Closed'):
        ctx.service.update(item['id'], {'resolved_at': '2026-02-01T00:00:00Z'})


@pytest.mark.parametrize('stamp', ['2025-12-31T23:59:59Z', '2999-01-01T00:00:00Z',
                                   '2026-02-01T00:00:00', 'yesterday'])
def test_resolution_date_must_be_a_real_past_timestamp_after_creation(ctx, stamp):
    item = ctx.repo.seed(status='In Progress')
    with pytest.raises(ApiError) as error:
        ctx.service.update(item['id'], {'status': 'Resolved', 'resolved_at': stamp})
    assert error.value.status == 400


@pytest.mark.parametrize('body,message', [(None, 'JSON object required'), ({}, 'Non-empty'),
                                          ({'title': 'renamed'}, 'Unknown fields'),
                                          ({'asset_id': 2}, 'Unknown fields'),
                                          ({'cvss_score': '9'}, 'cvss_score')])
def test_update_body_validation(ctx, body, message):
    item = ctx.repo.seed()
    with pytest.raises(ApiError, match=message):
        ctx.service.update(item['id'], body)


def test_concurrent_change_is_reported_as_conflict(ctx):
    item = ctx.repo.seed()
    ctx.repo.stale = True
    with pytest.raises(ApiError) as error:
        ctx.service.update(item['id'], {'description': 'Second editor'})
    assert error.value.status == 409


def test_escalation_to_critical_notifies_once(ctx):
    item = ctx.repo.seed(severity='High')
    with patch.object(svc, 'notification_event') as notify:
        ctx.service.update(item['id'], {'severity': 'Critical'})
        ctx.service.update(item['id'], {'description': 'Still critical'})
    notify.assert_called_once_with('CRITICAL_VULNERABILITY', item['id'], 'Critical')
    assert actions(ctx.events) == ['VULNERABILITY_UPDATED', 'VULNERABILITY_UPDATED']


# ---------- lookups and deletion ----------

@pytest.mark.parametrize('record_id,status', [(999, 404), (0, 400), (-3, 400)])
def test_get_missing_or_invalid_id(ctx, record_id, status):
    with pytest.raises(ApiError) as error:
        ctx.service.get(record_id)
    assert error.value.status == status


def test_delete_removes_and_audits(ctx):
    item = ctx.repo.seed()
    ctx.service.delete(item['id'])
    assert ctx.repo.get(item['id']) is None
    assert actions(ctx.events) == ['VULNERABILITY_DELETED']


def test_delete_race_reports_not_found(ctx):
    item = ctx.repo.seed()
    ctx.repo.vanish_on_delete = True
    with pytest.raises(ApiError) as error:
        ctx.service.delete(item['id'])
    assert error.value.status == 404 and ctx.events == []


# ---------- creation ----------

def test_create_normalises_checks_asset_and_audits(ctx, new_finding):
    with patch.object(svc, 'request_json', return_value={'id': 1}) as assets:
        result = ctx.service.create(new_finding)
    assert assets.call_args.args[:2] == ('GET', 'http://assets.test/TonyAbiHaidar/assets/1')
    assert result['title'] == 'Log4Shell on lab server'
    assert result['cve_id'] == 'CVE-2021-44228' and result['cvss_score'] == 10.0
    assert result['status'] == 'Open' and result['resolved_at'] is None
    assert actions(ctx.events) == ['VULNERABILITY_CREATED']


@pytest.mark.parametrize('field', sorted(svc.CREATE_FIELDS))
def test_create_requires_every_field(ctx, new_finding, field):
    new_finding.pop(field)
    with pytest.raises(ApiError, match='Missing required fields: ' + field):
        ctx.service.create(new_finding)


def test_create_rejects_asset_service_mismatch(ctx, new_finding):
    with patch.object(svc, 'request_json', return_value={'id': 2}):
        with pytest.raises(ApiError) as error:
            ctx.service.create(new_finding)
    assert error.value.status == 502 and ctx.repo.rows == {}


def test_create_without_assets_configuration_is_unavailable(ctx, new_finding):
    ctx.app.config['SERVICE_URLS'] = {'assets': ''}
    with pytest.raises(ApiError) as error:
        ctx.service.create(new_finding)
    assert error.value.status == 503


def test_create_database_constraint_becomes_conflict(ctx, new_finding):
    ctx.repo.fail_create = True
    with patch.object(svc, 'request_json', return_value={'id': 1}):
        with pytest.raises(ApiError) as error:
            ctx.service.create(new_finding)
    assert error.value.status == 409 and ctx.events == []


# ---------- search ----------

def test_search_filters_are_normalised(ctx):
    ctx.service.list_all({'cve_id': 'cve-2021-44228', 'asset_id': '7', 'status': 'Open'})
    assert ctx.repo.last_filters == {'cve_id': 'CVE-2021-44228', 'asset_id': 7, 'status': 'Open'}


@pytest.mark.parametrize('filters', [{'asset_id': 'abc'}, {'asset_id': '0'}, {'status': 'Done'},
                                     {'severity': 'Severe'}, {'cve_id': 'not-a-cve'}])
def test_search_rejects_bad_filters(ctx, filters):
    with pytest.raises(ApiError) as error:
        ctx.service.list_all(filters)
    assert error.value.status == 400


def test_repository_page_reads_only_the_requested_rows():
    with closing(sqlite3.connect(':memory:')) as db:
        db.row_factory = sqlite3.Row
        db.execute('CREATE TABLE vulnerabilities(id INTEGER PRIMARY KEY, severity TEXT, created_at TEXT)')
        db.executemany('INSERT INTO vulnerabilities VALUES(?,?,?)',
                       [(i, 'High' if i % 2 else 'Low', f'2026-01-{1 + i % 3:02d}') for i in range(1, 12)])
        repo = VulnerabilityRepository(db=db)
        everything = [row['id'] for row in repo.list_all({'severity': 'High'})]
        rows, total = repo.page({'severity': 'High'}, 2, 2)
        assert total == len(everything) == 6 and [row['id'] for row in rows] == everything[2:4]
        assert repo.page({}, 5, 10)[0][0]['id'] == [row['id'] for row in repo.list_all({})][10]
        with pytest.raises(ValueError):
            repo.page({'title': 'x'}, 1, 0)


def test_repository_refuses_unsupported_filters_and_updates():
    with closing(sqlite3.connect(':memory:')) as db:
        repo = VulnerabilityRepository(db=db)
        with pytest.raises(ValueError):
            repo.list_all({'title': 'x'})
        with pytest.raises(ValueError):
            repo.update(1, {'asset_id': 2}, {})
        with pytest.raises(ValueError):
            repo.update(1, {}, {})

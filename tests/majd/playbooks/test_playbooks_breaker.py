"""Service 9 circuit breaker on the assignee lookup (Sprint 2 enhancement) - Majd Aboul Hosn.

Assigning a response action checks the assignee through Identity's internal
lookup. While that lookup is failing the breaker opens, assignments fail fast
with 503 + Retry-After, and work that does not need the lookup keeps going.
"""
from types import SimpleNamespace

import pytest

from app.database.connection import get_db
from app.services.playbooks import create_app
from majd_testing import auth, fake_identity, seed_identity_tables
from stubs import FakeClock, running_stub

ROOT = '/MajdAboulHosn'
BASE = ROOT + '/playbooks'


@pytest.fixture
def service9(tmp_path):
    with running_stub() as stub:
        clock = FakeClock()
        app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 's9.db'), 'AUDIT_ENABLED': False,
                          'IDENTITY_RESOLVER': fake_identity, 'HTTP_TIMEOUT': 5,
                          'NOTIFICATION_IDENTITY_URL': stub.url + '/MajdAboulHosn/internal',
                          'NOTIFICATION_IDENTITY_TOKEN': 'identity-key',
                          'BREAKER_FAILURE_THRESHOLD': 3, 'BREAKER_RESET_SECONDS': 15, 'BREAKER_CLOCK': clock})
        with app.app_context():
            seed_identity_tables(get_db())
        result = app.test_cli_runner().invoke(args=['init-db', '--backup', str(tmp_path / 'backup.db')])
        assert result.exit_code == 0, result.output
        client = app.test_client()
        playbook = dict(name='Breaker demo', description='Phishing response', incident_category='Phishing', severity='High')
        assert client.post(BASE, json=playbook, headers=auth()).status_code == 201
        yield SimpleNamespace(client=client, stub=stub, clock=clock, steps=iter(range(1, 100)))


def add_action(s, assignee=None):
    body = {'action_description': 'Contain the host', 'step_number': next(s.steps)}
    if assignee is not None:
        body['assigned_user_id'] = assignee
    return s.client.post(BASE + '/1/actions', json=body, headers=auth())


def lookup_state(client):
    body = client.get(BASE + '/_diagnostics/breakers').get_json()
    return next(b for b in body['breakers'] if b['name'] == 'identity-lookup')


def test_assignee_breaker_full_cycle(service9):
    s = service9
    assert add_action(s, assignee=2).status_code == 201
    s.stub.down_for = {'lookup'}
    for _ in range(3):
        assert add_action(s, assignee=2).status_code == 502
    assert lookup_state(s.client)['state'] == 'open'
    reached = s.stub.hits['lookup']
    response = add_action(s, assignee=2)
    assert response.status_code == 503 and response.headers['Retry-After'] == '15'
    assert s.stub.hits['lookup'] == reached
    assert add_action(s).status_code == 201  # unassigned steps need no lookup and still work
    s.stub.down_for = set()
    s.clock.advance(15)
    assert add_action(s, assignee=2).status_code == 201
    assert [t['to_state'] for t in lookup_state(s.client)['transitions']] == ['open', 'half_open', 'closed']


def test_unknown_assignee_is_a_real_answer_not_a_failure(service9):
    for _ in range(4):
        assert add_action(service9, assignee=99).status_code == 404
    assert lookup_state(service9.client)['state'] == 'closed'


def test_readiness_reports_the_open_breaker(service9):
    s = service9
    s.stub.down_for = {'lookup'}
    for _ in range(3):
        add_action(s, assignee=2)
    checks = s.client.get(BASE + '/ready').get_json()['checks']
    assert checks['breaker:identity-lookup']['detail'] == 'open'

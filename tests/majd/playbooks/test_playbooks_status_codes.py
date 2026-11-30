"""Service 9 HTTP status codes (Sprint 2 requirement 5) - Majd Aboul Hosn.

One test per status code: 400, 401, 403, 404, 405, 500 and 503, all with the
same {"status": "error", "message": ...} body and no internal details.
"""
import logging

import pytest

from app.database.connection import get_db
from app.services.playbooks import create_app
from majd_testing import UNREACHABLE_IDENTITY, assert_error_body, auth, fake_identity, seed_identity_tables

ROOT = '/MajdAboulHosn'
BASE = ROOT + '/playbooks'
FAULT = BASE + '/_diagnostics/server-error'


def playbook(**changes):
    return dict(name='Status code demo', description='Created by the status code tests',
                incident_category='Phishing', severity='High') | changes


@pytest.fixture
def make_client(tmp_path):
    built = []

    def build(**config):
        built.append(config)
        number = len(built)
        settings = {'TESTING': True, 'DATABASE': str(tmp_path / f'service9-{number}.db'),
                    'AUDIT_OUTBOX': str(tmp_path / 'outbox.db'), 'AUDIT_SENDER': lambda event: None,
                    'IDENTITY_RESOLVER': fake_identity, 'FAULT_INJECTION': True,
                    'NOTIFICATION_IDENTITY_TOKEN': 'identity-key', 'HTTP_TIMEOUT': 5,
                    'NOTIFICATION_IDENTITY_URL': UNREACHABLE_IDENTITY.replace('RitaAbouFares/identity', 'MajdAboulHosn/internal')}
        settings.update(config)
        app = create_app(settings)
        with app.app_context():
            seed_identity_tables(get_db())
        result = app.test_cli_runner().invoke(args=['init-db', '--backup', str(tmp_path / f'backup-{number}.db')])
        assert result.exit_code == 0, result.output
        client = app.test_client()
        assert client.post(BASE, json=playbook(), headers=auth()).status_code == 201
        return client
    return build


@pytest.mark.parametrize('body', [None, {'name': 'x'}, playbook(severity='Extreme'), playbook(name='   '),
                                  playbook(created_by=1)])
def test_400_bad_request(make_client, body):
    assert_error_body(make_client().post(BASE, json=body, headers=auth()), 400)


@pytest.mark.parametrize('path,body', [(BASE + '/1/actions', {'action_description': 'Contain', 'step_number': 0}),
                                       (ROOT + '/actions/1/status', {}),
                                       (BASE + '?page_size=0', None)])
def test_400_bad_action_and_query(make_client, path, body):
    client = make_client()
    if body is None:
        response = client.get(path, headers=auth())
    elif path.endswith('/status'):
        client.post(BASE + '/1/actions', json={'action_description': 'Contain', 'step_number': 1}, headers=auth())
        response = client.put(path, json=body, headers=auth())
    else:
        response = client.post(path, json=body, headers=auth())
    assert_error_body(response, 400)


@pytest.mark.parametrize('headers', [{}, auth('expired-token'), {'Authorization': 'Bearer'}])
def test_401_unauthorized(make_client, headers):
    assert_error_body(make_client().get(BASE, headers=headers), 401)


@pytest.mark.parametrize('role,method,path', [('regular', 'get', BASE), ('auditor', 'post', BASE),
                                              ('analyst', 'delete', BASE + '/1'),
                                              ('auditor', 'post', BASE + '/1/actions')])
def test_403_forbidden(make_client, role, method, path):
    body = assert_error_body(getattr(make_client(), method)(path, json=playbook(), headers=auth(role)), 403)
    assert body['message'] == 'Insufficient permissions'


@pytest.mark.parametrize('method,path', [('get', BASE + '/987654'), ('put', ROOT + '/actions/987654/status'),
                                         ('get', ROOT + '/no-such-endpoint')])
def test_404_not_found(make_client, method, path):
    assert_error_body(getattr(make_client(), method)(path, json={'status': 'In Progress'}, headers=auth()), 404)


def test_405_method_not_allowed(make_client):
    assert_error_body(make_client().patch(BASE + '/1', headers=auth()), 405)


def test_500_is_logged_with_an_id_but_hides_details(make_client, caplog):
    with caplog.at_level(logging.ERROR):
        body = assert_error_body(make_client().get(FAULT, headers=auth()), 500)
    assert body['error_id'] in caplog.text and 'Simulated failure' in caplog.text


def test_500_route_is_off_unless_enabled(make_client):
    assert_error_body(make_client(FAULT_INJECTION=False).get(FAULT, headers=auth()), 404)


def test_503_when_identity_is_unreachable(make_client):
    client = make_client()
    client.application.config.update(IDENTITY_RESOLVER=None, IDENTITY_URL=UNREACHABLE_IDENTITY)
    assert assert_error_body(client.get(BASE, headers=auth()), 503)['message'] == 'identity dependency unavailable'


def test_503_when_assignee_lookup_is_unreachable(make_client):
    response = make_client().post(BASE + '/1/actions', headers=auth(),
                                  json={'action_description': 'Contain', 'step_number': 1, 'assigned_user_id': 2})
    assert assert_error_body(response, 503)['message'] == 'identity dependency unavailable'


def test_503_when_the_assignee_credential_is_missing(make_client):
    response = make_client(NOTIFICATION_IDENTITY_TOKEN='').post(
        BASE + '/1/actions', headers=auth(), json={'action_description': 'Contain', 'step_number': 1, 'assigned_user_id': 2})
    assert_error_body(response, 503)

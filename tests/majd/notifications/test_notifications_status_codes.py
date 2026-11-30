"""Service 8 HTTP status codes (Sprint 2 requirement 5) - Majd Aboul Hosn.

One test per status code: 400, 401, 403, 404, 405, 500 and 503, all with the
same {"status": "error", "message": ...} body and no internal details.
"""
import logging
from uuid import uuid4

import pytest

from app.database.connection import get_db
from app.services.notifications import create_app
from majd_testing import UNREACHABLE_IDENTITY, assert_error_body, auth, fake_identity, seed_identity_tables

BASE = '/MajdAboulHosn/notifications'
INGEST = '/MajdAboulHosn/internal/notification-events'
FAULT = BASE + '/_diagnostics/server-error'


def notification(**changes):
    return dict(user_id=2, title='Status code demo', message='Created by the status code tests',
                notification_type='Security Alert', severity='High') | changes


@pytest.fixture
def make_client(tmp_path):
    built = []

    def build(**config):
        built.append(config)
        settings = {'TESTING': True, 'DATABASE': str(tmp_path / f'service8-{len(built)}.db'),
                    'AUDIT_OUTBOX': str(tmp_path / 'outbox.db'), 'AUDIT_SENDER': lambda event: None,
                    'IDENTITY_RESOLVER': fake_identity, 'FAULT_INJECTION': True,
                    'NOTIFICATION_IDENTITY_TOKEN': 'identity-key', 'NOTIFICATION_INGEST_TOKEN': 'ingest-key',
                    'NOTIFICATION_IDENTITY_URL': UNREACHABLE_IDENTITY.replace('RitaAbouFares/identity', 'MajdAboulHosn/internal'),
                    'HTTP_TIMEOUT': 5}
        settings.update(config)
        app = create_app(settings)
        with app.app_context():
            seed_identity_tables(get_db())
        assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
        return app.test_client()
    return build


@pytest.mark.parametrize('body', [None, {'user_id': 2}, notification(notification_type='Email'),
                                  notification(severity='urgent'), notification(user_id=0)])
def test_400_bad_request(make_client, body):
    assert_error_body(make_client().post(BASE, json=body, headers=auth()), 400)


def test_400_bad_search_and_read_body(make_client):
    client = make_client()
    assert_error_body(client.get(BASE + '/search?status=Archived', headers=auth()), 400)
    assert_error_body(client.put(BASE + '/1/read', data='not json', headers=auth()), 400)


def test_400_malformed_event(make_client):
    response = make_client().post(INGEST, json={'event_id': 'x'}, headers={'X-Service-Token': 'ingest-key'})
    assert_error_body(response, 400)


@pytest.mark.parametrize('headers', [{}, auth('expired-token'), {'Authorization': 'Token abc'}])
def test_401_unauthorized(make_client, headers):
    assert_error_body(make_client().get(BASE + '/1', headers=headers), 401)


def test_401_bad_service_token(make_client):
    response = make_client().post(INGEST, json={}, headers={'X-Service-Token': 'wrong-key'})
    assert assert_error_body(response, 401)['message'] == 'Invalid service authentication'


@pytest.mark.parametrize('role,method,path', [('auditor', 'put', BASE + '/1/read'), ('regular', 'get', BASE + '/search'),
                                              ('analyst', 'delete', BASE + '/1'), ('analyst', 'get', BASE + '/user/1')])
def test_403_forbidden(make_client, role, method, path):
    assert_error_body(getattr(make_client(), method)(path, headers=auth(role)), 403)


@pytest.mark.parametrize('path', [BASE + '/987654', '/MajdAboulHosn/no-such-endpoint'])
def test_404_not_found(make_client, path):
    assert_error_body(make_client().get(path, headers=auth()), 404)


def test_405_method_not_allowed(make_client):
    assert_error_body(make_client().patch(BASE + '/1', headers=auth()), 405)


def test_500_is_logged_with_an_id_but_hides_details(make_client, caplog):
    with caplog.at_level(logging.ERROR):
        body = assert_error_body(make_client().get(FAULT, headers=auth()), 500)
    assert body['error_id'] in caplog.text and 'Simulated failure' in caplog.text


def test_500_route_is_off_unless_enabled(make_client):
    assert_error_body(make_client(FAULT_INJECTION=False).get(FAULT, headers=auth()), 404)


def test_503_when_identity_is_unreachable(make_client):
    client = make_client(IDENTITY_RESOLVER=None, IDENTITY_URL=UNREACHABLE_IDENTITY)
    assert assert_error_body(client.get(BASE + '/1', headers=auth()), 503)['message'] == 'identity dependency unavailable'


def test_503_when_recipient_lookup_is_unreachable(make_client):
    body = assert_error_body(make_client().post(BASE, json=notification(), headers=auth()), 503)
    assert body['message'] == 'identity dependency unavailable'


@pytest.mark.parametrize('missing', ['NOTIFICATION_IDENTITY_TOKEN', 'NOTIFICATION_INGEST_TOKEN'])
def test_503_when_a_service_credential_is_not_configured(make_client, missing):
    client = make_client(**{missing: ''})
    if missing == 'NOTIFICATION_IDENTITY_TOKEN':
        response = client.post(BASE, json=notification(), headers=auth())
    else:
        response = client.post(INGEST, json={'event_id': str(uuid4())}, headers={'X-Service-Token': 'any'})
    assert_error_body(response, 503)

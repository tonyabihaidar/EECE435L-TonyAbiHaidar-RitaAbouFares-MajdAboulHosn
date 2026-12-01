"""Service 7 HTTP status codes (Sprint 2 requirement 5) - Majd Aboul Hosn.

One test per status code: 400, 401, 403, 404, 405, 500 and 503, all with the
same {"status": "error", "message": ...} body and no internal details.
"""
import logging
from unittest.mock import patch

import pytest

from app.common.errors import ApiError
from app.database.connection import get_db
from app.services.vulnerabilities import create_app
from majd_testing import UNREACHABLE_IDENTITY, assert_error_body, auth, fake_identity, seed_identity_tables

BASE = '/MajdAboulHosn/vulnerabilities'
FAULT = BASE + '/_diagnostics/server-error'


def finding(**changes):
    return dict(title='Status code demo', description='Created by the status code tests',
                cve_id='CVE-2024-3094', cvss_score=10, severity='Critical', asset_id=1,
                discovery_source='pytest') | changes


@pytest.fixture
def make_client(tmp_path):
    built = []

    def build(**config):
        built.append(config)
        settings = {'TESTING': True, 'DATABASE': str(tmp_path / f'service7-{len(built)}.db'),
                    'AUDIT_OUTBOX': str(tmp_path / 'outbox.db'), 'AUDIT_SENDER': lambda event: None,
                    'IDENTITY_RESOLVER': fake_identity, 'FAULT_INJECTION': True,
                    'SERVICE_URLS': {'assets': 'http://assets.test/TonyAbiHaidar/assets'}}
        settings.update(config)
        app = create_app(settings)
        with app.app_context():
            seed_identity_tables(get_db())
        assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
        return app.test_client()
    with patch('app.services.vulnerabilities.service.request_json', return_value={'id': 1}):
        yield build


@pytest.mark.parametrize('body', [None, {'title': 'only a title'}, finding(cvss_score=11),
                                  finding(cve_id='CVE-24-1'), finding(severity='Severe')])
def test_400_bad_request(make_client, body):
    client = make_client()
    body_text = assert_error_body(client.post(BASE, json=body, headers=auth()), 400)
    assert body_text['message']


def test_400_bad_query(make_client):
    assert_error_body(make_client().get(BASE + '/search?status=Done', headers=auth()), 400)


@pytest.mark.parametrize('headers', [{}, auth('expired-token'), {'Authorization': 'Basic YWRtaW46eA=='}])
def test_401_unauthorized(make_client, headers):
    body = assert_error_body(make_client().get(BASE, headers=headers), 401)
    assert 'Bearer' in body['message'] or 'token' in body['message']


@pytest.mark.parametrize('role,method,path', [('regular', 'get', BASE), ('auditor', 'post', BASE),
                                              ('analyst', 'delete', BASE + '/1')])
def test_403_forbidden(make_client, role, method, path):
    body = assert_error_body(getattr(make_client(), method)(path, json=finding(), headers=auth(role)), 403)
    assert body['message'] == 'Insufficient permissions'


@pytest.mark.parametrize('path', [BASE + '/987654', '/MajdAboulHosn/no-such-endpoint'])
def test_404_not_found(make_client, path):
    assert_error_body(make_client().get(path, headers=auth()), 404)


def test_405_method_not_allowed(make_client):
    assert_error_body(make_client().patch(BASE + '/1', headers=auth()), 405)


def test_500_is_logged_with_an_id_but_hides_details(make_client, caplog):
    with caplog.at_level(logging.ERROR):
        body = assert_error_body(make_client().get(FAULT, headers=auth()), 500)
    assert len(body['error_id']) == 12
    assert body['error_id'] in caplog.text and 'Simulated failure' in caplog.text


def test_500_route_is_off_unless_enabled_and_admin_only(make_client):
    assert_error_body(make_client(FAULT_INJECTION=False).get(FAULT, headers=auth()), 404)
    assert_error_body(make_client().get(FAULT, headers=auth('analyst')), 403)


def test_503_when_identity_is_unreachable(make_client):
    # Windows retries a refused localhost connection for about 2 s, so allow 5 s;
    # a slower answer than HTTP_TIMEOUT would be a 504, not a 503.
    client = make_client(IDENTITY_RESOLVER=None, IDENTITY_URL=UNREACHABLE_IDENTITY, HTTP_TIMEOUT=5)
    body = assert_error_body(client.get(BASE, headers=auth()), 503)
    assert body['message'] == 'identity dependency unavailable'


def test_503_when_assets_is_unreachable(make_client):
    client = make_client()
    with patch('app.services.vulnerabilities.service.request_json',
               side_effect=ApiError(503, 'assets dependency unavailable')):
        assert_error_body(client.post(BASE, json=finding(), headers=auth()), 503)


def test_503_when_the_database_is_not_initialised(tmp_path):
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'empty.db'), 'AUDIT_ENABLED': False,
                      'IDENTITY_RESOLVER': fake_identity})
    assert_error_body(app.test_client().get(BASE, headers=auth()), 503)

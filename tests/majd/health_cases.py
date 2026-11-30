"""Health and readiness scenarios shared by the Service 7, 8 and 9 suites.

Each service's test_<service>_health.py defines a ``service`` fixture and does
``from health_cases import *`` so these tests run once per service.
"""
from threading import Thread
from types import SimpleNamespace

import pytest
from flask import Flask, jsonify
from werkzeug.serving import make_server

from app.database.connection import get_db
from majd_testing import UNREACHABLE_IDENTITY, seed_identity_tables

__all__ = ['dependency_stub', 'build', 'test_health_is_up_without_login_or_database',
           'test_ready_when_every_dependency_answers', 'test_not_ready_when_identity_is_down',
           'test_not_ready_when_tables_are_missing', 'test_degraded_when_only_audit_is_down',
           'test_not_ready_when_a_required_secret_is_missing', 'test_readiness_reveals_no_urls_or_secrets']


@pytest.fixture(scope='module')
def dependency_stub():
    """A real local HTTP server standing in for Identity, Assets and Audit (answers 401)."""
    stub = Flask('dependency_stub')

    @stub.route('/', defaults={'path': ''}, methods=['GET', 'POST'])
    @stub.route('/<path:path>', methods=['GET', 'POST'])
    def anything(path):
        return jsonify(status='error', message='Authentication required'), 401

    server = make_server('127.0.0.1', 0, stub, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f'http://127.0.0.1:{server.server_port}'
    server.shutdown()
    thread.join(timeout=5)


@pytest.fixture
def build(service, tmp_path, dependency_stub):
    """Create the service app pointing at the stub; initialise its tables unless told not to."""
    def make(initialise=True, **config):
        settings = {'TESTING': True, 'DATABASE': str(tmp_path / 'ready.db'), 'AUDIT_ENABLED': True,
                    'AUDIT_OUTBOX': str(tmp_path / 'outbox.db'), 'AUDIT_SENDER': lambda event: None,
                    'IDENTITY_URL': dependency_stub + '/RitaAbouFares/identity',
                    'AUDIT_URL': dependency_stub + '/RitaAbouFares/internal/logs',
                    'NOTIFICATION_IDENTITY_URL': dependency_stub + '/MajdAboulHosn/internal',
                    'NOTIFICATION_IDENTITY_TOKEN': 'identity-key', 'NOTIFICATION_INGEST_TOKEN': 'ingest-key',
                    'SERVICE_URLS': {'assets': dependency_stub + '/TonyAbiHaidar/assets'},
                    'READINESS_TIMEOUT': 0.5}
        settings.update(config)
        app = service.create_app(settings)
        if initialise:
            with app.app_context():
                seed_identity_tables(get_db())
            result = app.test_cli_runner().invoke(args=['init-db', *service.init_args(tmp_path)])
            assert result.exit_code == 0, result.output
        return SimpleNamespace(app=app, client=app.test_client(), prefix=service.prefix)
    return make


def ready(instance):
    response = instance.client.get(instance.prefix + '/ready')
    return response.status_code, response.get_json()


def test_health_is_up_without_login_or_database(build):
    instance = build(initialise=False)
    response = instance.client.get(instance.prefix + '/health')
    body = response.get_json()
    assert response.status_code == 200 and body['status'] == 'ok' and body['version'] == '2.0.0'
    assert body['service'] == instance.app.config['SERVICE_NAME']


def test_ready_when_every_dependency_answers(build, service):
    status, body = ready(build())
    assert status == 200 and body['status'] == 'ready', body
    assert set(body['checks']) >= {'database', 'identity', 'audit', *service.dependencies}
    assert all(check['status'] == 'up' for check in body['checks'].values())


def test_not_ready_when_identity_is_down(build):
    status, body = ready(build(IDENTITY_URL=UNREACHABLE_IDENTITY))
    assert status == 503 and body['status'] == 'not_ready'
    assert body['checks']['identity'] == {**body['checks']['identity'], 'status': 'down', 'detail': 'unreachable'}
    assert 'identity' in body['message']


def test_not_ready_when_tables_are_missing(build):
    status, body = ready(build(initialise=False))
    assert status == 503 and body['checks']['database']['status'] == 'down'


def test_degraded_when_only_audit_is_down(build):
    status, body = ready(build(AUDIT_URL='http://127.0.0.1:9/RitaAbouFares/internal/logs'))
    assert status == 200 and body['status'] == 'degraded'
    assert body['checks']['audit']['critical'] is False and 'audit' in body['message']


def test_not_ready_when_a_required_secret_is_missing(build, service):
    if not service.required_settings:
        pytest.skip('this service has no required secret')
    key = service.required_settings[0]
    status, body = ready(build(**{key: ''}))
    assert status == 503 and body['checks']['setting:' + key]['detail'] == 'not configured'


def test_readiness_reveals_no_urls_or_secrets(build, dependency_stub):
    _, body = ready(build(IDENTITY_URL=UNREACHABLE_IDENTITY))
    text = str(body)
    assert '127.0.0.1' not in text and dependency_stub not in text
    assert 'identity-key' not in text and 'ingest-key' not in text

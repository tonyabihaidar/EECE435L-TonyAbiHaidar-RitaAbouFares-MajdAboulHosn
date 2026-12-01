"""Service 8 circuit breaker and fallback (Sprint 2 enhancement) - Majd Aboul Hosn.

Critical alerts fan out to all active responders, read from Identity's internal
lookup. While that lookup fails or its breaker is open, the service delivers to
the last validated responder list (at most RECIPIENT_CACHE_SECONDS old) and
marks the response with X-Fallback. Lookups without a safe fallback fail fast.
"""
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.database.connection import get_db
from app.services.notifications import create_app
from majd_testing import auth, fake_identity, seed_identity_tables
from stubs import FakeClock, running_stub

BASE = '/MajdAboulHosn/notifications'
INGEST = '/MajdAboulHosn/internal/notification-events'
SERVICE = {'X-Service-Token': 'ingest-key'}


@pytest.fixture
def make_service(tmp_path):
    with running_stub() as stub:
        def make(**config):
            clock = FakeClock()
            settings = {'TESTING': True, 'DATABASE': str(tmp_path / f's8-{uuid4().hex[:6]}.db'), 'AUDIT_ENABLED': False,
                        'IDENTITY_RESOLVER': fake_identity, 'HTTP_TIMEOUT': 5,
                        'NOTIFICATION_IDENTITY_URL': stub.url + '/MajdAboulHosn/internal',
                        'NOTIFICATION_IDENTITY_TOKEN': 'identity-key', 'NOTIFICATION_INGEST_TOKEN': 'ingest-key',
                        'BREAKER_FAILURE_THRESHOLD': 3, 'BREAKER_RESET_SECONDS': 15, 'BREAKER_CLOCK': clock}
            settings.update(config)
            app = create_app(settings)
            with app.app_context():
                seed_identity_tables(get_db())
            assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
            return SimpleNamespace(client=app.test_client(), stub=stub, clock=clock)
        yield make


def alert(resource_id=7):
    return dict(event_id=str(uuid4()), kind='CRITICAL_VULNERABILITY', resource_id=resource_id,
                severity='Critical', user_id=None, timestamp='2026-01-02T00:00:00Z')


def state(client):
    body = client.get(BASE + '/_diagnostics/breakers').get_json()
    return next(b for b in body['breakers'] if b['name'] == 'identity-lookup')


def stored_for(client, user_id):
    # Search reads the database only; /user/{id} would need the (open) lookup for an Administrator.
    return client.get(f'{BASE}/search?user_id={user_id}', headers=auth()).get_json()['pagination']['total']


def test_alerts_use_cached_responders_while_lookup_is_down(make_service):
    s = make_service()
    first = s.client.post(INGEST, json=alert(1), headers=SERVICE)
    assert first.status_code == 201 and 'X-Fallback' not in first.headers
    s.stub.down_for = {'recipients'}
    for number in range(2, 5):  # failures 1-3: lookup fails, cached responders are used
        response = s.client.post(INGEST, json=alert(number), headers=SERVICE)
        assert response.status_code == 201 and response.headers['X-Fallback'] == 'identity-lookup'
        assert response.get_json()['recipient_count'] == 2
    assert state(s.client)['state'] == 'open'
    reached = s.stub.hits['recipients']
    response = s.client.post(INGEST, json=alert(5), headers=SERVICE)  # open: no call, still delivered
    assert response.status_code == 201 and response.headers['X-Fallback'] == 'identity-lookup'
    assert s.stub.hits['recipients'] == reached
    assert stored_for(s.client, 1) == stored_for(s.client, 2) == 5


def test_without_a_fresh_cache_the_alert_is_refused(make_service):
    s = make_service(RECIPIENT_CACHE_SECONDS=0)
    s.client.post(INGEST, json=alert(1), headers=SERVICE)
    s.stub.down_for = {'recipients'}
    response = s.client.post(INGEST, json=alert(2), headers=SERVICE)
    assert response.status_code == 502 and 'X-Fallback' not in response.headers


def test_open_breaker_fails_fast_for_recipient_checks(make_service):
    s = make_service()
    s.stub.down = True
    for _ in range(3):
        assert s.client.post(INGEST, json=alert(), headers=SERVICE).status_code == 502
    reached = sum(s.stub.hits.values())
    body = dict(user_id=2, title='Manual', message='Needs a lookup', notification_type='Security Alert', severity='High')
    response = s.client.post(BASE, json=body, headers=auth())
    assert response.status_code == 503 and response.headers['Retry-After'] == '15'
    assert sum(s.stub.hits.values()) == reached


def test_breaker_recovers_after_a_successful_trial(make_service):
    s = make_service()
    s.stub.down = True
    for _ in range(3):
        s.client.post(INGEST, json=alert(), headers=SERVICE)
    s.stub.down = False
    s.clock.advance(15)
    assert s.client.post(INGEST, json=alert(), headers=SERVICE).status_code == 201
    assert [t['to_state'] for t in state(s.client)['transitions']] == ['open', 'half_open', 'closed']

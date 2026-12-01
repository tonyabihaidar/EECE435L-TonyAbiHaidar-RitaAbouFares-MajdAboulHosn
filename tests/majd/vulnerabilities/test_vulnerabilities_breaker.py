"""Circuit breaker (Sprint 2 enhancement) - Majd Aboul Hosn.

Part 1 unit-tests the CircuitBreaker state machine with a fake clock.
Part 2 shows it on Service 7's real HTTP calls to Assets and Identity, using a
local dependency stub that can be switched off.
"""
from types import SimpleNamespace

import pytest

from app.common.errors import ApiError
from app.common.majd_breaker import BreakerOpenError, CircuitBreaker
from app.database.connection import get_db
from app.services.vulnerabilities import create_app
from majd_testing import auth, seed_identity_tables
from stubs import FakeClock, running_stub

BASE = '/MajdAboulHosn/vulnerabilities'


# ---------------------------------------------------------------- unit tests

@pytest.fixture
def unit(tmp_path):
    """A breaker with threshold 3 and a 10 s reset, inside an app context that records audit events."""
    events = []
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'u.db'), 'AUDIT_SENDER': events.append,
                      'AUDIT_OUTBOX': str(tmp_path / 'o.db')})
    clock = FakeClock()
    with app.app_context():
        yield SimpleNamespace(breaker=CircuitBreaker('demo', 3, 10, clock), clock=clock, events=events)


def down(*_args, **_kwargs):
    raise ApiError(503, 'demo dependency unavailable')


def up(*_args, **_kwargs):
    return 'answer'


def fail_times(breaker, count):
    for _ in range(count):
        with pytest.raises(ApiError):
            breaker.call(down)


def test_closed_breaker_passes_calls_through(unit):
    assert unit.breaker.call(up) == 'answer' and unit.breaker.state == 'closed'


def test_opens_after_threshold_consecutive_failures(unit):
    fail_times(unit.breaker, 2)
    assert unit.breaker.state == 'closed' and unit.breaker.failures == 2
    fail_times(unit.breaker, 1)
    assert unit.breaker.state == 'open'
    assert [e['action'] for e in unit.events] == ['CIRCUIT_OPENED']


def test_open_breaker_fails_fast_without_calling(unit):
    fail_times(unit.breaker, 3)
    calls = []
    with pytest.raises(BreakerOpenError) as error:
        unit.breaker.call(lambda: calls.append('called'))
    assert calls == [] and error.value.status == 503 and error.value.retry_after == 10
    assert unit.breaker.rejected == 1


def test_retry_after_counts_down(unit):
    fail_times(unit.breaker, 3)
    unit.clock.advance(7.2)
    with pytest.raises(BreakerOpenError) as error:
        unit.breaker.call(up)
    assert error.value.retry_after == 3


def test_half_open_trial_success_closes(unit):
    fail_times(unit.breaker, 3)
    unit.clock.advance(10)
    assert unit.breaker.call(up) == 'answer'
    assert unit.breaker.state == 'closed' and unit.breaker.failures == 0
    assert [h['to_state'] for h in unit.breaker.history] == ['open', 'half_open', 'closed']
    assert [e['action'] for e in unit.events] == ['CIRCUIT_OPENED', 'CIRCUIT_CLOSED']


def test_half_open_trial_failure_reopens_for_a_new_period(unit):
    fail_times(unit.breaker, 3)
    unit.clock.advance(10)
    fail_times(unit.breaker, 1)
    assert unit.breaker.state == 'open'
    unit.clock.advance(9)
    with pytest.raises(BreakerOpenError):
        unit.breaker.call(up)


def test_only_one_trial_call_while_half_open(unit):
    fail_times(unit.breaker, 3)
    unit.clock.advance(10)
    seen = []

    def trial():
        seen.append(unit.breaker.state)
        with pytest.raises(BreakerOpenError):      # a second caller during the trial
            unit.breaker.call(up)
        return 'trial ok'
    assert unit.breaker.call(trial) == 'trial ok' and seen == ['half_open']


@pytest.mark.parametrize('status', [400, 401, 403, 404, 409])
def test_real_answers_do_not_count_as_failures(unit, status):
    fail_times(unit.breaker, 2)

    def answered(*_args):
        raise ApiError(status, 'dependency answered')
    with pytest.raises(ApiError):
        unit.breaker.call(answered)
    assert unit.breaker.failures == 0 and unit.breaker.state == 'closed'


def test_unexpected_exceptions_count_and_propagate(unit):
    def broken():
        raise ValueError('bad payload')
    for _ in range(3):
        with pytest.raises(ValueError):
            unit.breaker.call(broken)
    assert unit.breaker.state == 'open'


def test_fallback_is_used_on_failure_and_while_open(unit):
    assert unit.breaker.call(down, fallback=lambda: 'cached') == 'cached'
    fail_times(unit.breaker, 2)
    assert unit.breaker.state == 'open'
    assert unit.breaker.call(up, fallback=lambda: 'cached') == 'cached'


def test_empty_fallback_still_raises(unit):
    fail_times(unit.breaker, 3)
    with pytest.raises(BreakerOpenError):
        unit.breaker.call(up, fallback=lambda: None)


# ------------------------------------------------------- Service 7 over HTTP

@pytest.fixture
def service7(tmp_path):
    with running_stub() as stub:
        clock = FakeClock()
        app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 's7.db'), 'AUDIT_ENABLED': False,
                          'IDENTITY_URL': stub.url + '/RitaAbouFares/identity', 'HTTP_TIMEOUT': 5,
                          'SERVICE_URLS': {'assets': stub.url + '/TonyAbiHaidar/assets'},
                          'BREAKER_FAILURE_THRESHOLD': 3, 'BREAKER_RESET_SECONDS': 15, 'BREAKER_CLOCK': clock})
        with app.app_context():
            seed_identity_tables(get_db())
        assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
        yield SimpleNamespace(client=app.test_client(), stub=stub, clock=clock)


def finding():
    return dict(title='Breaker demo', description='Created while testing the breaker', cve_id='CVE-2024-3094',
                cvss_score=10, severity='Critical', asset_id=1, discovery_source='pytest')


def breaker_state(client, name):
    body = client.get(BASE + '/_diagnostics/breakers').get_json()
    return next(b for b in body['breakers'] if b['name'] == name)


def test_assets_breaker_full_cycle(service7):
    client, stub = service7.client, service7.stub
    assert client.post(BASE, json=finding(), headers=auth()).status_code == 201
    stub.down_for = {'assets'}
    for _ in range(3):  # closed: each call reaches Assets and fails
        assert client.post(BASE, json=finding(), headers=auth()).status_code == 502
    assert breaker_state(client, 'assets')['state'] == 'open'
    reached = stub.hits['assets']
    response = client.post(BASE, json=finding(), headers=auth())  # open: fails fast
    assert response.status_code == 503 and response.headers['Retry-After'] == '15'
    assert 'circuit open' in response.get_json()['message'] and stub.hits['assets'] == reached
    stub.down_for = set()
    service7.clock.advance(15)  # half-open: one trial call reaches Assets again
    assert client.post(BASE, json=finding(), headers=auth()).status_code == 201
    state = breaker_state(client, 'assets')
    assert state['state'] == 'closed'
    assert [t['to_state'] for t in state['transitions']] == ['open', 'half_open', 'closed']


def test_identity_breaker_protects_every_request(service7):
    client, stub = service7.client, service7.stub
    stub.down = True
    for _ in range(3):
        assert client.get(BASE, headers=auth()).status_code == 502
    reached = stub.hits['identity']
    response = client.get(BASE, headers=auth())
    assert response.status_code == 503 and stub.hits['identity'] == reached
    ready = client.get(BASE + '/ready').get_json()
    assert ready['checks']['breaker:identity'] == {'status': 'down', 'critical': False, 'detail': 'open'}


def test_identity_rejections_do_not_open_the_breaker(service7):
    for _ in range(5):
        assert service7.client.get(BASE, headers=auth('stolen-token')).status_code == 401
    assert breaker_state(service7.client, 'identity')['state'] == 'closed'

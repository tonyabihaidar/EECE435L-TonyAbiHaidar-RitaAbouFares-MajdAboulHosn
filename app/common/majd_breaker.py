"""Circuit breakers for the outgoing calls of Majd Aboul Hosn's services
(Sprint 2 enhancement).

States
    closed     calls go through; consecutive dependency failures are counted.
    open       after BREAKER_FAILURE_THRESHOLD failures in a row, calls fail at
               once with 503 + Retry-After (or use a fallback) for
               BREAKER_RESET_SECONDS, instead of waiting for HTTP_TIMEOUT each time.
    half_open  after the reset time one trial call is let through. Success
               closes the breaker; failure opens it again. Other calls arriving
               during the trial are rejected.

Only dependency faults count as failures: HTTP 502/503/504 from request_json
(unreachable, timed out, invalid answer) and unexpected exceptions. A 400, 401,
403 or 404 is a real answer from a healthy dependency and resets the count.

Breakers used by Services 7-9
    identity         token validation (all three services); no fallback
    assets           Service 7 asset check on create; no fallback
    identity-lookup  Services 8 and 9 internal user lookups; critical-alert
                     fan-out falls back to the last good responder list
"""
import os
import threading
import time

from flask import current_app, g, jsonify

from app.common.errors import ApiError
from app.common.service_runtime import audit_event, request_json

DEPENDENCY_FAULTS = {502, 503, 504}
MAX_HISTORY = 50


class BreakerOpenError(ApiError):
    """503 raised without calling the dependency while its breaker is open."""

    def __init__(self, name, retry_after):
        super().__init__(503, f'{name} dependency unavailable (circuit open); retry in {retry_after} s')
        self.retry_after = retry_after


class CircuitBreaker:
    def __init__(self, name, failure_threshold=3, reset_seconds=15.0, clock=time.monotonic):
        self.name = name
        self.failure_threshold = failure_threshold
        self.reset_seconds = reset_seconds
        self.clock = clock
        self.state = 'closed'
        self.failures = 0
        self.opened_at = None
        self.trial_in_progress = False
        self.rejected = 0
        self.history = []
        self._lock = threading.Lock()

    # ----- state handling (called with the lock held) -----
    def _move(self, state, reason):
        previous, self.state = self.state, state
        self.history.append(dict(at=round(time.time(), 3), from_state=previous, to_state=state, reason=reason))
        del self.history[:-MAX_HISTORY]
        return previous, state, reason

    def _retry_after(self):
        remaining = self.reset_seconds - (self.clock() - self.opened_at)
        return max(1, int(remaining + 0.999))

    def _before_call(self):
        """Return (allowed, transition). Raises nothing; the caller decides."""
        if self.state == 'open':
            if self.clock() - self.opened_at < self.reset_seconds:
                self.rejected += 1
                return False, None
            transition = self._move('half_open', 'reset timeout elapsed; allowing one trial call')
            self.trial_in_progress = True
            return True, transition
        if self.state == 'half_open':
            if self.trial_in_progress:
                self.rejected += 1
                return False, None
            self.trial_in_progress = True
        return True, None

    def _on_success(self):
        self.failures = 0
        if self.state == 'half_open':
            self.trial_in_progress = False
            self.opened_at = None
            return self._move('closed', 'trial call succeeded')
        return None

    def _on_failure(self, detail):
        self.failures += 1
        if self.state == 'half_open':
            self.trial_in_progress = False
            self.opened_at = self.clock()
            return self._move('open', 'trial call failed: ' + detail)
        if self.state == 'closed' and self.failures >= self.failure_threshold:
            self.opened_at = self.clock()
            return self._move('open', f'{self.failures} consecutive failures; last: {detail}')
        return None

    # ----- public API -----
    def call(self, fn, *args, fallback=None, **kwargs):
        with self._lock:
            allowed, transition = self._before_call()
            retry_after = None if allowed else self._retry_after() if self.state == 'open' else 1
        _report(self, transition)
        if not allowed:
            return _fallback_or_raise(self, fallback, BreakerOpenError(self.name, retry_after))
        try:
            result = fn(*args, **kwargs)
        except ApiError as exc:
            if exc.status not in DEPENDENCY_FAULTS:
                with self._lock:
                    transition = self._on_success()
                _report(self, transition)
                raise
            with self._lock:
                transition = self._on_failure(f'HTTP {exc.status}')
            _report(self, transition)
            return _fallback_or_raise(self, fallback, exc)
        except Exception as exc:
            with self._lock:
                transition = self._on_failure(type(exc).__name__)
            _report(self, transition)
            raise
        with self._lock:
            transition = self._on_success()
        _report(self, transition)
        return result

    def snapshot(self):
        with self._lock:
            return dict(name=self.name, state=self.state, consecutive_failures=self.failures,
                        failure_threshold=self.failure_threshold, reset_seconds=self.reset_seconds,
                        retry_after_seconds=self._retry_after() if self.state == 'open' else None,
                        rejected_calls=self.rejected, transitions=list(self.history[-10:]))


def _report(breaker, transition):
    if not transition:
        return
    previous, state, reason = transition
    current_app.logger.warning('Circuit breaker %s: %s -> %s (%s)', breaker.name, previous, state, reason)
    if state == 'open':
        audit_event('CIRCUIT_OPENED', f'Circuit breaker {breaker.name} opened: {reason}', severity='Warning')
    elif state == 'closed':
        audit_event('CIRCUIT_CLOSED', f'Circuit breaker {breaker.name} closed: {reason}')


def _fallback_or_raise(breaker, fallback, error):
    if fallback is not None:
        value = fallback()
        if value is not None:
            current_app.logger.warning('Circuit breaker %s: served fallback instead of failing', breaker.name)
            g.majd_fallback = breaker.name
            return value
    raise error


def breaker(name):
    """The app's breaker called ``name`` (created on first use)."""
    registry = current_app.extensions['majd_breakers']
    with registry['lock']:
        if name not in registry['items']:
            registry['items'][name] = CircuitBreaker(
                name, int(current_app.config['BREAKER_FAILURE_THRESHOLD']),
                float(current_app.config['BREAKER_RESET_SECONDS']),
                current_app.config.get('BREAKER_CLOCK') or time.monotonic)
        return registry['items'][name]


def resolve_identity_through_breaker(token):
    """IDENTITY_RESOLVER for service_runtime.require_roles: the same request, behind a breaker."""
    return breaker('identity').call(request_json, 'GET', current_app.config['IDENTITY_URL'],
                                    token=token, service='identity')


def install_majd_breakers(app, prefix, names):
    """Create the registry, the breaker-aware identity resolver, the 503 handler and the status route."""
    app.config.setdefault('BREAKER_FAILURE_THRESHOLD', int(os.getenv('BREAKER_FAILURE_THRESHOLD', '3')))
    app.config.setdefault('BREAKER_RESET_SECONDS', float(os.getenv('BREAKER_RESET_SECONDS', '15')))
    app.config.setdefault('IDENTITY_RESOLVER', resolve_identity_through_breaker)
    app.extensions['majd_breakers'] = {'lock': threading.Lock(), 'items': {}}

    def states():
        with app.app_context():
            return {name: breaker(name).state for name in names}
    app.config['MAJD_BREAKER_STATES'] = states

    @app.errorhandler(BreakerOpenError)
    def breaker_open(exc):
        response = jsonify(status='error', message=exc.message)
        response.headers['Retry-After'] = str(exc.retry_after)
        return response, 503

    @app.after_request
    def fallback_header(response):
        if getattr(g, 'majd_fallback', None):
            response.headers['X-Fallback'] = g.majd_fallback
        return response

    @app.get(prefix + '/_diagnostics/breakers', endpoint='majd_breakers')
    def breaker_status():
        """Read-only breaker states for operators and the demo; no secrets, no URLs."""
        return jsonify(service=app.config['SERVICE_NAME'], breakers=[breaker(name).snapshot() for name in names])

# Enhancement: Circuit Breaker — Majd Aboul Hosn

**Owner:** Majd Aboul Hosn · **Target services:** 7 Vulnerabilities, 8 Notifications, 9 Playbooks
**Code:** `app/common/majd_breaker.py`, used in `vulnerabilities/service.py`,
`notifications/service.py`, `playbooks/service.py` and for token validation.

## Problem

Every request to Services 7–9 calls Identity to validate the token. Creating a
vulnerability also calls Assets, and notifications/playbooks call Identity's
internal user lookup. When one of these is down, each request waits up to
`HTTP_TIMEOUT` and then fails, which ties up worker threads and keeps hitting a
service that is already struggling.

## Design

| Breaker | Protects | Behaviour while open |
|---|---|---|
| `identity` | token validation (all three services) | 503 + `Retry-After`; no fallback, because skipping authentication would be unsafe |
| `assets` | Service 7 asset check on `POST /vulnerabilities` | 503 + `Retry-After` |
| `identity-lookup` | Service 8 recipient checks, Service 9 assignee checks | critical alerts use the cached responder list (`X-Fallback: identity-lookup`); other lookups get 503 + `Retry-After` |

States:

```
 closed --(3 dependency failures in a row)--> open --(15 s pass)--> half_open
   ^                                            ^                      |
   |                                            +------(trial fails)---+
   +-----------------------(trial succeeds)----------------------------+
```

- **Counted as failures:** 502, 503 and 504 from `request_json` (unreachable,
  timed out, invalid answer) and unexpected exceptions.
- **Not counted:** 400/401/403/404/409, which are real answers from a working
  dependency. A wrong token therefore never opens the identity breaker.
- **Half-open:** exactly one trial call goes through. Calls that arrive during
  the trial get 503 at once.
- **Configuration:** `BREAKER_FAILURE_THRESHOLD` (default 3), `BREAKER_RESET_SECONDS`
  (default 15) and `RECIPIENT_CACHE_SECONDS` (default 600, the maximum age of the
  fallback responder list), from the environment or the app config.
- **Observability:** each transition is logged (`Circuit breaker assets: closed -> open
  (...)`) and audited (`CIRCUIT_OPENED` / `CIRCUIT_CLOSED`).
  `GET <prefix>/_diagnostics/breakers` shows state, failure count, Retry-After,
  rejected calls and the last transitions. `/ready` reports an open breaker as
  a non-critical check.

Token validation goes through the breaker by giving `service_runtime.require_roles`
a breaker-aware `IDENTITY_RESOLVER`, so the shared runtime file is unchanged.

## Demonstration (local)

1. Start Identity (5000), Assets (5007) and Service 7 (5004) with
   `BREAKER_RESET_SECONDS=30`.
2. `POST /MajdAboulHosn/vulnerabilities`: 201 (closed).
3. Stop Assets. Send the POST three times: each waits for the timeout, then 502/503.
4. `GET /MajdAboulHosn/vulnerabilities/_diagnostics/breakers`: `assets` is `open`.
5. POST again: an immediate 503 `assets dependency unavailable (circuit open); retry in N s`
   with a `Retry-After` header, and nothing reaches Assets.
6. Start Assets and wait for the reset time. The next POST is the half-open
   trial and returns 201. The breaker is `closed`, with transitions
   open → half_open → closed.

## Tests

- `tests/majd/vulnerabilities/test_vulnerabilities_breaker.py`: unit tests of the
  state machine with a fake clock, plus the Assets and Identity breakers over
  real HTTP.
- `tests/majd/notifications/test_notifications_breaker.py`: responder fallback,
  the stale-cache refusal, fail-fast, and recovery.
- `tests/majd/playbooks/test_playbooks_breaker.py`: assignee breaker; unassigned
  actions keep working while it is open.

`tests/majd/stubs.py` provides the switchable local dependency server and the
fake clock.

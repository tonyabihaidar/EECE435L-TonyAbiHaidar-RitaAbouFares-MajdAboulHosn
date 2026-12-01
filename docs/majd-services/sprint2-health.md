# Enhancement: Health and Readiness Checks — Majd Aboul Hosn

**Owner:** Majd Aboul Hosn · **Target services:** 7 Vulnerabilities, 8 Notifications, 9 Playbooks
**Code:** `app/common/majd_health.py`, wired in each service's `create_app`

## Endpoints (no login needed)

| Service | Liveness | Readiness |
|---|---|---|
| 7 | `GET :5004/MajdAboulHosn/vulnerabilities/health` | `GET :5004/MajdAboulHosn/vulnerabilities/ready` |
| 8 | `GET :5005/MajdAboulHosn/notifications/health` | `GET :5005/MajdAboulHosn/notifications/ready` |
| 9 | `GET :5006/MajdAboulHosn/playbooks/health` | `GET :5006/MajdAboulHosn/playbooks/ready` |

- **`/health`** answers whether the process is alive. It touches nothing else and
  returns `200 {"status": "ok", "service", "version", "uptime_seconds"}` as long as
  the process can answer.
- **`/ready`** answers whether this instance can serve real requests now. It runs
  all checks in parallel (each limited by `READINESS_TIMEOUT`, default 1 s) and
  returns:
  - `200 "ready"`: every check passed;
  - `200 "degraded"`: only non-critical checks failed, so the service works in a reduced way;
  - `503 "not_ready"`: at least one critical check failed; `message` names it.

## What is checked

| Check | 7 | 8 | 9 | Critical | Up means |
|---|---|---|---|---|---|
| `database` | `vulnerabilities`, `assets` | `notifications`, `notification_events`, `users` | `playbooks`, `response_actions`, `response_action_history`, `users` | yes | the SQLite file opens read-only and the tables exist |
| `identity` | ✓ | ✓ | ✓ | yes | the token-validation service answers HTTP < 500 |
| `assets` | ✓ | | | yes | Assets answers (needed to create vulnerabilities) |
| `recipient_lookup` / `assignee_lookup` | | ✓ | ✓ | yes | Identity's internal user lookup answers |
| `setting:NOTIFICATION_*_TOKEN` | | ✓ | ✓ | yes | the service credential is configured (only presence is reported) |
| `audit` | ✓ | ✓ | ✓ | no | Audit answers; while down, events wait in the local outbox |
| `notification_events` | when enabled | | | no | Service 8 answers; while down, alerts wait in the outbox |
| `breaker:<name>` | ✓ | ✓ | ✓ | no | the circuit breaker for that dependency is not open |

A probe counts any HTTP answer below 500 as "up": a 401 or 404 still proves the
dependency is running. Probes send no credentials. Responses never include
URLs, tokens or exception text, which is why the endpoints can stay public.

## How an operator uses them

- **Docker / Compose:** the container `HEALTHCHECK` calls `/health`, so Docker
  restarts or flags a process that stops answering. `/ready` is used before sending
  traffic, e.g. a load balancer only routes to instances returning 200.
- **Troubleshooting:** a 503 from `/ready` names the failing dependency
  (`"Not ready: identity unavailable"`), so the operator checks Identity on port
  5000 before looking at this service.
- **Degraded:** `"degraded"` with `audit` down means requests still succeed, but
  audit events are queued. Run `flask flush-audit` after Audit is back.

## Tests

`tests/majd/health_cases.py` holds seven scenarios that run against each service
(`tests/majd/<service>/test_<service>_health.py`) with a real local HTTP stub
standing in for the dependencies. Service 7 skips the "missing secret" scenario
because it has no required secret.

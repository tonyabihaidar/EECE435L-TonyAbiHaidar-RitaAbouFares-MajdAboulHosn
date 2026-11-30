# Docker and containerization — Services 7, 8, 9 (Majd Aboul Hosn)

## Files

| File | Purpose |
|---|---|
| `app/services/vulnerabilities/Dockerfile` | Service 7 image `majd/vulnerabilities-service:2.0` |
| `app/services/notifications/Dockerfile` | Service 8 image `majd/notifications-service:2.0` |
| `app/services/playbooks/Dockerfile` | Service 9 image `majd/playbooks-service:2.0` |
| `app/services/*/Dockerfile.dockerignore` | Per-image ignore list: only `requirements.txt` and `app/` are sent to the builder |
| `docker/majd/dependency.Dockerfile` | Generic image for the teammate services Services 7–9 depend on (Identity, Assets, Audit) and for the setup job |
| `docker/majd/init.sh` | One-off setup: creates all tables in dependency order and the first administrator |
| `docker/majd/compose.yaml` | The whole stack: 3 services, 3 dependencies, setup job, network, volume |
| `docker/majd/majd.env.example`, `majd-admin.env.example` | Templates for the git-ignored secret files |
| `docker/majd/smoke_test.py`, `restart_demo.py`, `live_demo.py` | Repeatable demonstrations; their output is in `evidence/majd/docker/` |

## Image design (all three services)

- `python:3.13-slim` base. Dependencies are installed in their own layer before
  the code is copied, so code changes rebuild in seconds.
- Only the files the service imports are copied: the shared runtime
  (`app/common/errors.py`, `service_runtime.py`, `notification_delivery.py`,
  `majd_*.py`, `app/database/connection.py`) and the service package.
  Teammates' services are not in the image.
- The app is served by **gunicorn** (production WSGI server) on `0.0.0.0:<port>`
  with 1 worker × 8 threads. One process keeps one circuit-breaker state.
- The container runs as the unprivileged user `majd` (uid 10001).
- `/data` is a declared volume owned by `majd`. The database and the
  audit/notification outboxes live there via `*_DATABASE` / `*_OUTBOX`.
- `HEALTHCHECK` calls the service's own `/health` every 15 s.
- **No secrets in the image.** Tokens come from `env_file` at run time. Checked:
  `docker history` of each image has 0 layers with a token or password value.
  The administrator password is only given to the setup job (`majd-admin.env`).

## Compose stack

```
docker compose -f docker/majd/compose.yaml up -d --build
```

| Container | Image | Host → container port | Role |
|---|---|---|---|
| majd-vulnerabilities | majd/vulnerabilities-service:2.0 | 8004 → 5004 | Service 7 |
| majd-notifications | majd/notifications-service:2.0 | 8005 → 5005 | Service 8 |
| majd-playbooks | majd/playbooks-service:2.0 | 8006 → 5006 | Service 9 |
| majd-identity | majd/dependency-runtime:2.0 | 8000 → 5000 | login, token validation, internal user lookup |
| majd-assets | majd/dependency-runtime:2.0 | 8007 → 5007 | asset records |
| majd-audit | majd/dependency-runtime:2.0 | internal only | audit events |
| init (one-off) | majd/dependency-runtime:2.0 | — | creates tables and the administrator, then exits 0 |

- **Network:** `majd-net` (bridge). Services reach each other by Compose name, e.g.
  `IDENTITY_URL=http://identity:5000/RitaAbouFares/identity`. Only the ports
  above are published; Audit is not reachable from the host.
- **Storage:** named volume `majd-data` at `/data` in every container: one shared
  SQLite database (as in Sprint 1), the outboxes, and pre-migration backups.
  The data survives `docker restart`, `docker stop/start` and
  `docker compose down`/`up` (shown in `09_stop_restart_persistence.txt`).
  `docker compose down -v` deletes it.
- **Start order:** `init` must finish successfully before any service starts;
  Services 7–9 also wait for Identity to be healthy.
- **Restart policy:** `unless-stopped`.

## Makefile targets (from a service directory)

`make docker-build`, `docker-up`, `docker-ps`, `docker-logs`, `docker-restart`, `docker-down`.

## Evidence (`evidence/majd/docker/`)

| File | Shows |
|---|---|
| `01_compose_build.txt` | BuildKit output for all images |
| `02_compose_ps.txt`, `03_port_mapping.txt` | containers healthy, host → container ports |
| `04_end_to_end.txt` | login → asset → Critical vulnerability → automatic notification in Service 8 → playbook → recommendation using Assets and Service 7 over the network |
| `05_logs_vulnerabilities.txt` | gunicorn start-up, health checks, Service 9 (172.21.0.6) calling Service 7 |
| `06_network.txt`, `07_volume.txt` | network members and IPs, volume contents, non-root user |
| `08_secrets_check.txt` | which secret variables each container receives, and 0 secret values in image layers |
| `09_stop_restart_persistence.txt` | stop → connection refused and graceful degradation in Service 9 → start → healthy → same record; compose down/up → same record |
| `10_status_codes_live.txt` | 400/401/403/404/405/500/503 on the running containers; the 500's `error_id` matches the server log |
| `11_health_readiness_live.txt` | ready → degraded (Audit stopped) → not ready (Assets stopped) → ready |
| `12_circuit_breaker_live.txt` | Assets stopped: 3 failures of ~4 s each, then 503 in 12 ms with `Retry-After: 30`, half-open trial, closed |

## Limitations

- SQLite on a shared volume works for this stack because each service runs one
  process, but it allows only one writer at a time. A production deployment would
  move to a database server.
- When a container is stopped, Docker's DNS lookup for its name takes about 4 s
  before failing, which is not covered by `HTTP_TIMEOUT`. The circuit breaker
  removes this delay after the threshold is reached.
- The dependency containers are a convenience for running Services 7–9; the
  teammates' own Dockerfiles can replace them without changes to the services.

# Security Incident Detection and Response Management System (Backend)

Sprint 1 backend for EECE435L Software Tools Lab (AUB). Nine independent Flask REST services share one SQLite database, authenticate with bearer tokens, and write security-relevant events to an immutable audit log.

| Team member | Services |
|---|---|
| Tony Abi Haidar | 1 Users, 2 Assets, 3 Incidents |
| Rita Abou Fares | 4 Threat Intelligence, 5 Security Audit Logging, 6 Security Reports |
| Majd Aboul Hosn | 7 Vulnerability Management, 8 Notification Management, 9 Playbook Management |

## Services

Every route contains its owner's full name, as the assignment requires.

| # | Service | Default URL | Route prefix | Run command |
|---|---|---|---|---|
| 1 | Users / Identity | `http://127.0.0.1:5000` | `/TonyAbiHaidar/users` | `run_service.py identity` |
| 2 | Assets | `http://127.0.0.1:5007` | `/TonyAbiHaidar/assets` | `run_service.py assets` |
| 3 | Incidents (and investigation notes) | `http://127.0.0.1:5008` | `/TonyAbiHaidar/incidents` | `run_service.py incidents` |
| 4 | Threat Intelligence | `http://127.0.0.1:5001` | `/RitaAbouFares/threats` | `run_service.py threats` |
| 5 | Security Audit Logging | `http://127.0.0.1:5002` | `/RitaAbouFares/logs` | `run_service.py audit` |
| 6 | Security Reports | `http://127.0.0.1:5003` | `/RitaAbouFares/reports` | `run_service.py reports` |
| 7 | Vulnerability Management | `http://127.0.0.1:5004` | `/MajdAboulHosn/vulnerabilities` | `run_service.py vulnerabilities` |
| 8 | Notification Management | `http://127.0.0.1:5005` | `/MajdAboulHosn/notifications` | `run_service.py notifications` |
| 9 | Playbook Management | `http://127.0.0.1:5006` | `/MajdAboulHosn/playbooks` | `run_service.py playbooks` |

Each service runs as its own process. Every service except identity authenticates callers through the identity API and never reads the `users` or `sessions` tables directly. Incidents validates reporters and analysts through the identity API and affected assets through the assets API (`GET /TonyAbiHaidar/assets/internal/{id}`, protected by the shared `X-Service-Token`, because Regular Users may report incidents but may not read assets). Reports and the vulnerability, notification and playbook services also use HTTP APIs for cross-service data. Reports have no table.

API documentation:

- [Users, Assets and Incidents](docs/security-services/users-assets-incidents-api.md) (Tony Abi Haidar)
- [Threats, Audit Logs and Reports](docs/security-services/api.md) (Rita Abou Fares)
- [Vulnerabilities](docs/majd-services/api.md), [Notifications](docs/majd-services/service8.md), [Playbooks](docs/majd-services/service9.md) (Majd Aboul Hosn)

## Requirements

- Python 3.10 or newer
- Git
- PowerShell for the commands below
- Postman (Newman optional) for API verification

## Installation

Open PowerShell in the repository root:

```powershell
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -c requirements-lock.txt
if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
}
```

Use an installed Python 3.10+ interpreter in place of `py -3` if the Windows launcher is unavailable. Runtime-only installations can use `requirements.txt` with the same constraints file.

## Configuration

Edit the local `.env` (never commit it). Generate private random values with:

```powershell
& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

| Setting | Purpose |
|---|---|
| `AUDIT_INGEST_TOKEN` | Shared key that lets every service deliver audit events (`X-Service-Token`). Required for automatic audit logging. |
| `NOTIFICATION_INGEST_TOKEN`, `NOTIFICATION_IDENTITY_TOKEN` | Two different private keys for Service 8 (event ingestion and restricted user lookup). Do not reuse the audit key. |
| `NOTIFICATIONS_ENABLED` | `false` by default; set to `true` after initializing Service 8 and setting both keys to turn on automatic notifications. |
| `*_DATABASE` | SQLite file per service; all default to `instance/security.db` so foreign keys can be enforced. |
| `*_URL`, `*_API_URL` | Where each service finds the others (defaults use ports 5000-5008 as in the table above). |
| `*_OUTBOX` | Local retry queues for audit and notification deliveries (separate files per producer). |

`.env.example` lists every variable with its default. No password or service key belongs in source control or exported API collections. Run commands from the repository root; process environment variables take precedence over `.env`. If a port changes, update every matching URL and restart the affected processes.

## Database initialization

Back up an existing database first. Initialize in this order (identity first, because other services create foreign keys to `users`; audit before Service 7-9 migrations):

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.assets:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.incidents:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.threats:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.audit_logs:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.vulnerabilities:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.notifications:create_app' init-db
New-Item -ItemType Directory -Force -Path backups | Out-Null
& .\.venv\Scripts\python.exe -m flask --app 'app.services.playbooks:create_app' init-db --backup '.\backups\pre-service9.db'
```

The initializers add missing schema and keep existing records. Existing audit databases created before Services 7-9 need the backed-up migrations `migrate-service7`, `migrate-service8` and `migrate-service9` on the audit application (see the [Majd service docs](docs/majd-services/schema.md)); a fresh audit database already supports all nine service names. `init-db` for notifications upgrades an older `notifications` table so deleting a user also deletes that user's notifications.

If no usable administrator exists, create one interactively:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' create-admin
```

### Database deliverables

`database/schema.sql` (13 tables, primary and foreign keys, CHECK constraints, indexes, audit triggers), `database/sample_data.sql` and `database/queries.sql` are the SQL deliverables. Build a throw-away database from them and verify every foreign key with:

```powershell
& .\.venv\Scripts\python.exe scripts\load_database.py --db instance\demo.db --sample --force
```

The [database design](docs/security-services/database.md) contains the ER diagram, table list, relationships and design decisions; the [persistence notes](docs/security-services/schema.md) cover audit and outbox details.

## Running the applications

Open one PowerShell terminal per service at the repository root. Start audit and identity first, then the rest:

```powershell
& .\.venv\Scripts\python.exe run_service.py audit
& .\.venv\Scripts\python.exe run_service.py identity
& .\.venv\Scripts\python.exe run_service.py assets
& .\.venv\Scripts\python.exe run_service.py incidents
& .\.venv\Scripts\python.exe run_service.py threats
& .\.venv\Scripts\python.exe run_service.py reports
& .\.venv\Scripts\python.exe run_service.py vulnerabilities
& .\.venv\Scripts\python.exe run_service.py notifications
& .\.venv\Scripts\python.exe run_service.py playbooks
```

The launcher binds to `127.0.0.1`; use `--port <number>` to override a port and update dependent URLs.

## Authentication and authorization

Send `POST /TonyAbiHaidar/users/login` to the identity application:

```json
{
  "identifier": "<existing username or email>",
  "password": "<private password>"
}
```

Use the returned `access_token` as `Authorization: Bearer <access_token>`. Tokens are opaque sessions with an eight-hour lifetime. Roles are `Administrator`, `Security Analyst`, `Auditor` and `Regular User`; permissions are enforced on the server and the per-service matrices are in the API documents linked above. In short:

- Administrators manage users, assets, threats, vulnerabilities and playbooks and may assign, change and remove roles with `PUT /TonyAbiHaidar/users/{id}` (`role`, `account_status`); each change is audited as `ROLE_CHANGED`.
- Security Analysts work incidents, investigation notes, threats, vulnerabilities and playbook actions; Auditors have read access to audit logs, threats and reports; Regular Users report incidents and manage their own notifications.
- Trusted service-to-service calls use `X-Service-Token`, separate from bearer authentication.

## Audit logging and notifications

- Users, assets, incidents, threats, reports, vulnerabilities and playbooks write audit events (login, user changes, role changes, incident updates, deletions and so on). `logs.user_id` is a foreign key to `users(id)` (`ON DELETE SET NULL`), so deleting an account never deletes its audit history. Audit records cannot be updated or deleted.
- Service 8 creates notifications for new accounts, incident assignment and Critical incidents, threats and vulnerabilities once `NOTIFICATIONS_ENABLED=true`. Notifications belong to a user and are removed with that user.
- A failed delivery never fails the business operation; it is kept in the producer's outbox and retried with the producer's CLI:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' flush-audit --limit 100
& .\.venv\Scripts\python.exe -m flask --app 'app.services.threats:create_app' flush-audit --limit 100
& .\.venv\Scripts\python.exe -m flask --app 'app.services.incidents:create_app' flush-notifications --limit 100
```

Repeated event ids never create duplicate logs. Business writes and outbox writes use separate transactions, so a crash between them can lose an event.

## Verification

Automated tests (isolated databases, including live HTTP integration tests):

```powershell
& .\.venv\Scripts\python.exe -B -m pytest tests -q -p no:cacheprovider
```

Postman: import a collection and its environment from `postman/`, fill credentials only in private local values, and run the folders in order so IDs and tokens come from real responses.

| Services | Collections |
|---|---|
| 1, 2, 3 (Tony) | `UserServiceAPI.json`, `AssetServiceAPI.json`, `IncidentServiceAPI.json` with `local.postman_environment.json` |
| 4, 5, 6 (Rita) | `security-services.postman_collection.json` with `local.postman_environment.json` |
| 7, 8, 9 (Majd) | `majd-service7/8/9.postman_collection.json` with the matching `majd-service*.postman_environment.json` |

Set `expected_vulnerabilities_status=200` and the Service 7 URL in the local environment now that Service 7 exists. See the [Postman guide](postman/README.md). The collections create records in the target database, so use a development database. Automated results are not a substitute for the manual Postman evidence required by the assignment.

## Project layout

```text
app/
  common/                 Authentication, HTTP helpers, audit and notification integration
  database/               Identity application connection and schema
  services/
    users/ assets/ incidents/                    Tony Abi Haidar
    threats/ audit_logs/ reports/                Rita Abou Fares
    vulnerabilities/ notifications/ playbooks/   Majd Aboul Hosn
database/                 schema.sql, sample_data.sql, queries.sql
docs/security-services/   API contracts, database design, ER diagram
docs/majd-services/       Services 7-9 API, schema, implementation, testing
postman/                  Collections and environments
scripts/                  load_database.py and helpers
tests/                    Unit and HTTP integration tests
run_service.py            Launcher for each service
```
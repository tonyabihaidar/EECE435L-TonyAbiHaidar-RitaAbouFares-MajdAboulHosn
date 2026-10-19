# Security Incident Detection and Response Management Backend

Backend APIs for managing users, assets, security incidents, threat intelligence, audit records, and security reports. The project uses Flask, SQLite, and bearer-token authentication.

## Services

| Application | Default URL | Responsibility |
|---|---|---|
| Users / Identity | `http://127.0.0.1:5000` | Users, login, and bearer-session validation for every other service |
| Threat Intelligence | `http://127.0.0.1:5001` | Threat indicator creation, search, updates, and deletion |
| Security Audit Logging | `http://127.0.0.1:5002` | Immutable audit records, searches, user history, and trusted event ingestion |
| Security Reports | `http://127.0.0.1:5003` | Live aggregation through the other services' APIs |
| Vulnerability Management (Majd Aboul Hosn) | `http://127.0.0.1:5004` | Asset-linked findings, remediation lifecycle, search and report source |
| Notification Management (Majd Aboul Hosn) | `http://127.0.0.1:5005` | Private user notifications, read tracking and authenticated event ingestion |
| Playbook Management (Majd Aboul Hosn) | `http://127.0.0.1:5006` | Ordered response actions, workflow tracking and retained execution history |
| Asset Management | `http://127.0.0.1:5007` | Assets (`/TonyAbiHaidar/assets`) and the internal asset lookup used by incidents |
| Incident Management | `http://127.0.0.1:5008` | Incidents, assignment, status, and investigation notes (`/TonyAbiHaidar/incidents`) |

The identity, assets, incidents, threat, and audit applications use the same SQLite file by default. Each application owns its tables. Every service except identity authenticates through the identity API and never reads the users or sessions tables. Incidents validates reporters and analysts through the identity API and affected assets through the assets API (`GET /TonyAbiHaidar/assets/internal/{id}`, protected by the shared `X-Service-Token`, because Regular Users may report incidents but may not read assets). Reports retrieve source data through HTTP APIs and have no database table.

Every route contains its owner's full name, as the assignment requires: `/TonyAbiHaidar/users`, `/TonyAbiHaidar/assets`, `/TonyAbiHaidar/incidents` and `/RitaAbouFares/...` for threats, audit logs, reports and identity integration. See the [users/assets/incidents API documentation](docs/security-services/users-assets-incidents-api.md) and the [threats/audit/reports API contract](docs/security-services/api.md) for methods, permissions, request bodies, and errors.

## Requirements

- Python 3.10 or newer
- Git
- PowerShell for the commands below
- Postman for manual API verification, if required

## Installation

Open PowerShell in the repository root. For a new checkout, create a virtual environment and install the development dependencies using the checked-in version constraints:

```powershell
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -c requirements-lock.txt
if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
}
```

Use an installed Python 3.10+ interpreter in place of `py -3` if the Windows launcher is unavailable. Keep an existing virtual environment and local configuration when restarting an established checkout. Runtime-only installations can use `requirements.txt` with the same constraints file.

## Configuration

Edit the local `.env` file. Set `AUDIT_INGEST_TOKEN` to a private random value shared by the audit service and all event producers. Generate a value locally with:

```powershell
& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Keep this value private. The template intentionally leaves it blank; a copied template alone does not configure trusted ingestion. No user password or service credential belongs in source control or exported API collections.

The default local configuration includes:

```dotenv
IDENTITY_DATABASE=instance/security.db
THREATS_DATABASE=instance/security.db
AUDIT_DATABASE=instance/security.db
IDENTITY_URL=http://127.0.0.1:5000/RitaAbouFares/identity
AUDIT_URL=http://127.0.0.1:5002/RitaAbouFares/internal/logs
VULNERABILITIES_API_URL=http://127.0.0.1:5004/MajdAboulHosn/vulnerabilities
ASSETS_API_URL=http://127.0.0.1:5007/TonyAbiHaidar/assets
INCIDENTS_API_URL=http://127.0.0.1:5008/TonyAbiHaidar/incidents
HTTP_TIMEOUT=2
```

Run commands from the repository root so relative paths resolve consistently. Existing process environment variables take precedence over `.env`. If a port changes, update all matching service URLs and restart the affected processes. Existing `.env` files need the Service 7 URL added explicitly; a blank value still means unavailable.

## Database initialization

Back up an existing database before initialization or schema changes. Stop local writers or use SQLite's backup API to obtain a consistent backup.

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.assets:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.incidents:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.threats:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.audit_logs:create_app' init-db
```

These initializers add missing schema and preserve existing records. They do not migrate an incompatible older schema. The identity application owns users and sessions, assets owns assets, incidents owns incidents and investigation notes; threats and audit own their respective tables. Initialize the identity database first, then assets, incidents, threats and audit (so the audit FK can be created). Producer outboxes use separate local files. See the [database design](docs/security-services/database.md) (ER diagram, tables, keys, `database/schema.sql`, `database/sample_data.sql`) and [persistence notes](docs/security-services/schema.md) for constraints, relationships, and retention decisions.

If no usable administrator account exists, create one interactively:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' create-admin
```

Use an unused username and email, and a password of at least 12 characters. Existing valid administrator accounts can log in without this step.

## Running the applications

Open six PowerShell terminals at the repository root. Start audit first, then identity, then the others (assets before incidents), with one command per terminal:

```powershell
& .\.venv\Scripts\python.exe run_service.py audit
```

```powershell
& .\.venv\Scripts\python.exe run_service.py identity
```

```powershell
& .\.venv\Scripts\python.exe run_service.py threats
```

```powershell
& .\.venv\Scripts\python.exe run_service.py reports
```

```powershell
& .\.venv\Scripts\python.exe run_service.py assets
```

```powershell
& .\.venv\Scripts\python.exe run_service.py incidents
```

The launcher binds to `127.0.0.1`. Use `--port <number>` to override a default listening port and update dependent URLs accordingly.

## Authentication and authorization

Send `POST /TonyAbiHaidar/users/login` to the identity application with this JSON structure:

```json
{
  "identifier": "<existing username or email>",
  "password": "<private password>"
}
```

Use the actual returned `access_token` in `Authorization: Bearer <access_token>` on protected requests. The project uses opaque session tokens, with an eight-hour lifetime. Roles are `Administrator`, `Security Analyst`, `Auditor`, and `Regular User`.

Permissions are enforced on the server. Administrators manage threats and audit records; Analysts can read and search threats and can retrieve individual audit records or search logs; Auditors can list and retrieve threats and can read audit history. Reports allow Administrators and Auditors. Regular Users cannot access these three security services. The [API contract](docs/security-services/api.md) records the detailed matrices and assignment ambiguities.

Trusted automatic audit ingestion uses `X-Service-Token`, separate from public bearer authentication. Public manual log creation remains administrator-only.

## Verification

Run the Python suite with:

```powershell
& .\.venv\Scripts\python.exe -B -m pytest tests -q -p no:cacheprovider
```

The suite uses isolated databases and includes live HTTP integration tests. Test fixtures and dependency stubs do not establish successful integration with an absent production service.

For Postman, import:

- `postman/security-services.postman_collection.json`
- `postman/local.postman_environment.json`

Supply credentials only in private local environment values. Follow the numbered folders in order so IDs and tokens come from actual responses. The expanded `security-services-evidence.postman_collection.json` adds source activity and audit verification cases. These collections create local verification records; use them against an appropriate development database. See the [Postman guide](postman/README.md).

## Audit delivery recovery

Each producer retains unsuccessful audit deliveries in its own durable outbox. Retry a producer's queue with its `flush-audit` command, for example:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' flush-audit --limit 100
& .\.venv\Scripts\python.exe -m flask --app 'app.services.threats:create_app' flush-audit --limit 100
```

The audit and reports applications expose the same CLI through their factories. Repeated event UUIDs do not create duplicate logs. Avoid replaying events while comparing a captured audit baseline with a report. Business writes and outbox writes use separate transactions; a crash between them can lose an event.

## Integration status

- Incident and summary reports consume the existing incident API when its configured dependencies are available.
- Vulnerability reporting consumes Service 7 when its URL is configured and the service is running. A blank/unavailable dependency still returns an explicit error rather than invented zero totals.
- Reports return explicit upstream errors: malformed data can produce `502`, unavailable dependencies `503`, and timeouts `504`.
- Administrators assign, update and remove roles with `PUT /TonyAbiHaidar/users/{id}` (`role`, `account_status`); each change is audited as `ROLE_CHANGED`.
- `logs.user_id` is a physical foreign key to `users(id)` (`ON DELETE SET NULL`) whenever both tables share a database; see the [database design](docs/security-services/database.md).
- Public audit creation/deletion and rejected internal-ingestion authentication currently lack automatic audit events. These coverage gaps remain open.
- Reports read services sequentially and do not guarantee a distributed snapshot during concurrent writes.
- Users, assets, and incidents run as separate applications on ports 5000, 5007, and 5008 with the `/TonyAbiHaidar` route prefix.
- Existing databases created before the audit foreign key are upgraded in place by `init-db` (rows are kept; actor ids without a matching user become NULL).

## Project layout

```text
app/
  common/                 Authentication, HTTP helpers, audit integration
  database/               Identity application connection and schema
  services/
    users/                Users and sessions (served by the identity application)
    assets/               Assets (own application, port 5007)
    incidents/            Incidents and investigation notes (own application, port 5008)
    threats/              Threat Intelligence
    audit_logs/           Security Audit Logging
    reports/              Security Reports
docs/security-services/   API, schema, and development documentation
postman/                  API collections and blank environment template
tests/                    Unit and HTTP integration tests
run_service.py            Local service launcher
```

## Development documentation

### Majd Aboul Hosn Service 7

Service 7 uses `/MajdAboulHosn/vulnerabilities` and launches with `python -B run_service.py vulnerabilities`.
Its database must share the identity database so its physical asset foreign key can be enforced;
asset validation and authentication still use HTTP. Initialize identity first, then Service 7 with
`python -B -m flask --app app.services.vulnerabilities:create_app init-db`.
Existing audit databases require the explicit, backed-up `migrate-service7` command to expand
their CHECK constraint. Fresh audit initialization already supports the new service name.

See the [API contract](docs/majd-services/api.md), [schema](docs/majd-services/schema.md),
and [implementation walkthrough](docs/majd-services/implementation.md). Request bodies and
execution order are supplied in the Service 7 Postman collection.
No automated test result is a substitute for manual Postman evidence.

### Majd Aboul Hosn Service 8

Service 8 launches with `python -B run_service.py notifications`. It adds six name-prefixed
public APIs, ownership restrictions, read-date tracking, and opt-in automatic notifications for
incident assignments, Critical incident/threat/vulnerability events and active account creation.
Start with the [Service 8 contract](docs/majd-services/service8.md), then
review the [API, schema and integration contract](docs/majd-services/service8.md).
Existing `.env` files need two new, distinct private service keys and notification URLs; the
template defaults automatic generation off until initialized/configured. Keep the existing audit key.
The explicit `migrate-service8` audit command backs up existing data before extending its allowlist.
Notification delivery failures preserve successful source operations and queue for each producer's
`flush-notifications` CLI. Tests use isolated databases, with event generation explicitly opted in.
### Majd Aboul Hosn Service 9

Service 9 launches with `python -B run_service.py playbooks`. It implements the six assignment
APIs under `/MajdAboulHosn`, including `/actions/{id}/status`, validates assignees through the
existing restricted identity API, and records audit events. Playbook deletion hides the record
while preserving immutable action history. It adds no invented execute endpoint or notification trigger.
See the [Service 9 contract](docs/majd-services/service9.md) and
[API/schema design](docs/majd-services/service9.md). Initialization requires an explicit backup;
audit's `migrate-service9` preserves existing logs. The service documentation uses per-terminal environment
variables so the existing `.env` need not be edited. Do not reset any database or recreate accounts.

Keep local credentials, working databases, outboxes, backups, generated documentation, caches, and populated Postman exports out of new commits. Ignore rules do not remove files already tracked in Git; existing tracked database and credential-containing artifacts require a separate team review.

Automated regression results and coverage: [Services 7?9 testing record](docs/majd-services/testing.md).

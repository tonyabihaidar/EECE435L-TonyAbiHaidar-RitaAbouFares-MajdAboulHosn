# Security Incident Detection and Response Management Backend

Flask and SQLite backend for users, assets, incidents, and security auditing. Threat Intelligence adds threat indicator CRUD, validation, and search on port 5001.

## Available applications

The identity application hosts users, sessions, assets, and incidents on port 5000. Security Audit Logging runs independently on port 5002, with administrator-only manual creation, read/search permissions, trusted event ingestion, and immutable stored records. Threat Intelligence adds threat indicator CRUD, validation, and search on port 5001.

This branch contains audit integration and Threat Intelligence. Security Reports is added by the dependent reports branch. Shared HTTP helpers and configuration contain contracts used by those later services; they do not make those applications available on this branch.

Public audit routes use `/RitaAbouFares/logs`, `/RitaAbouFares/logs/search`, `/RitaAbouFares/logs/{id}`, and `/RitaAbouFares/logs/user/{user_id}`. Identity integration uses `/RitaAbouFares/identity`. Threat routes use /RitaAbouFares/threats and its search and ID paths.

## Setup

Use Python 3.10+ and PowerShell from the repository root:

```powershell
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -c requirements-lock.txt
if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
}
```

Set a private random `AUDIT_INGEST_TOKEN` in the local `.env`, shared by all event producers and audit. Preserve existing local configuration. Database settings default to the same `instance/security.db`, with service-owned tables and separate producer outboxes. Do not commit local credentials, database files, backups, or populated API exports. Some template settings are reserved for dependent service branches.

Back up existing data before initialization. The following commands add missing tables and preserve rows; they do not migrate incompatible older schemas:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.audit_logs:create_app' init-db
& .\.venv\Scripts\python.exe -m flask --app 'app.services.threats:create_app' init-db
```

Create an administrator only if a valid account is unavailable:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' create-admin
```

## Running

Start each application in a separate terminal at the repository root. Start audit first, followed by identity and threats:

```powershell
& .\.venv\Scripts\python.exe run_service.py audit
& .\.venv\Scripts\python.exe run_service.py identity
& .\.venv\Scripts\python.exe run_service.py threats
```

Authenticate through `POST /users/login` using an existing identifier and private password. Use the actual returned `access_token` as Bearer authentication. Server-side roles use `Administrator`, `Security Analyst`, `Auditor`, and `Regular User`. Trusted audit ingestion uses its private service credential rather than a public administrator token.

## Tests and recovery

```powershell
& .\.venv\Scripts\python.exe -B -m pytest tests/test_audit_logs.py tests/test_service_runtime.py tests/test_threats.py -q -p no:cacheprovider
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' flush-audit --limit 100
```

Tests use isolated data. The retry command replays the identity producer's durable queue; other producers expose the same CLI through their factory. Event UUIDs prevent duplicate ingestion. Business and outbox writes are separate transactions.

## Integration limits

Audit actors are nullable historical references without a physical user foreign key. Public log creation/deletion and rejected internal-ingestion authentication currently lack automatic events. A real role-management operation is still needed for role-change auditing. Existing teammate route prefixes and the combined identity/assets/incidents architecture need review against the assignment. Ignore rules do not remove a database or credential-containing files already tracked by Git.

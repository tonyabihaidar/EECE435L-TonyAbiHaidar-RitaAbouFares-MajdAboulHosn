# Majd Aboul Hosn — Service 7, 8 and 9 test suites

One folder per service. Every suite builds its Flask apps with temporary
SQLite files (pytest `tmp_path`), so `instance/security.db` and any
demonstration data are never read or written.

| Folder | Service | Files |
|---|---|---|
| `vulnerabilities/` | 7 Vulnerabilities | `_unit` (service rules, fake repository), `_api` (all endpoints and roles), `_http` (real HTTP with Identity, Assets, Audit) |
| `notifications/` | 8 Notifications | `_unit`, `_api`, `_delivery` (event outbox and retry), `_http` |
| `playbooks/` | 9 Playbooks | `_unit`, `_api`, `_migrations` (backup-first schema setup), `_http` |

Shared helpers: `conftest.py` (import paths), `majd_testing.py` (schema path),
`http_system.py` (starts real Identity, Assets, Incidents, Threats, Audit and
Reports servers on free ports for the `_http` tests).

## Run

From the repository root (PowerShell):

```powershell
.\.venv\Scripts\python.exe -m pytest tests\majd -v
.\.venv\Scripts\python.exe -m pytest tests\majd\vulnerabilities -v
.\.venv\Scripts\python.exe -m pytest tests\majd --cov=app.services.vulnerabilities --cov=app.services.notifications --cov=app.services.playbooks --cov-report=term-missing
```

The suites also run from a service directory, which is how the service
Makefiles call them.

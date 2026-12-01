# Security Incident Detection and Response Management System

**EECE435L — Software Tools Lab | Sprint 1 | American University of Beirut**

This is a backend application for keeping track of cybersecurity incidents in an organization. Instead of storing reports in scattered emails or spreadsheets, employees can report incidents, security staff can investigate them, and administrators can manage the related people and systems. The application also tracks threats, vulnerabilities, actions taken, and security activity.

The project focuses on **REST APIs**, not a graphical website. You interact with the system using **Postman** (or another HTTP client).

## What we wanted to achieve

- Give employees a straightforward way to report security problems.
- Help security teams record, investigate, and follow incidents from opening to closure.
- Keep an inventory of company assets and their security risks.
- Restrict actions based on a person's role and keep an audit trail of important events.
- Provide reports, notifications, and response playbooks to support day-to-day security work.

## The team and work distribution

Each member was responsible for designing, implementing, documenting, and testing three services. We then integrated the services into one application ecosystem.

| Team member | Services and responsibilities |
| --- | --- |
| **Tony Abi Haidar** | **1. Users and Identity** — accounts, login, and roles; **2. Assets** — asset inventory and search; **3. Incidents** — incident reporting, assignment, status updates, and investigation notes. |
| **Rita Abou Fares** | **4. Threat Intelligence** — known malicious indicators; **5. Security Audit Logging** — security activity history; **6. Security Reports** — summary and detailed reports. |
| **Majd Aboul Hosn** | **7. Vulnerabilities** — security weaknesses and remediation status; **8. Notifications** — alerts and user notifications; **9. Playbooks** — predefined response procedures and actions. |

## How the system works

The nine services run separately on different local ports, but use the same SQLite database by default. Services communicate through HTTP APIs when they need information from another service. Users first authenticate through the Identity service and then send their access token to protected endpoints. Permissions depend on whether they are an **Administrator**, **Security Analyst**, **Auditor**, or **Regular User**.

An example workflow is: an employee reports a suspicious email → a security administrator assigns an analyst → the analyst adds investigation notes and advances the incident through its allowed statuses → the system records relevant security actions in the audit log. Notifications can also be enabled.

## Services and addresses

| # | Service | Port | API prefix | Launch name |
| --- | --- | --- | --- | --- |
| 1 | Users and Identity | 5000 | `/TonyAbiHaidar/users` | `identity` |
| 2 | Assets | 5007 | `/TonyAbiHaidar/assets` | `assets` |
| 3 | Incidents | 5008 | `/TonyAbiHaidar/incidents` | `incidents` |
| 4 | Threat Intelligence | 5001 | `/RitaAbouFares/threats` | `threats` |
| 5 | Audit Logging | 5002 | `/RitaAbouFares/logs` | `audit` |
| 6 | Reports | 5003 | `/RitaAbouFares/reports` | `reports` |
| 7 | Vulnerabilities | 5004 | `/MajdAboulHosn/vulnerabilities` | `vulnerabilities` |
| 8 | Notifications | 5005 | `/MajdAboulHosn/notifications` | `notifications` |
| 9 | Playbooks | 5006 | `/MajdAboulHosn/playbooks` | `playbooks` |

All addresses start with `http://127.0.0.1:` followed by the port shown above. For example, Users login is `POST http://127.0.0.1:5000/TonyAbiHaidar/users/login`.

## How to install and run it (Windows PowerShell)

You need **Python 3.10 or newer** and **Postman**. Run these commands from the project folder.

**1. Set up Python and install packages:**

```powershell
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -c requirements-sprint2-lock.txt
Copy-Item .env.example .env
```

If `.env` already exists, keep it rather than overwriting it. Open `.env` and set private, randomly generated values for service-to-service authentication, especially `AUDIT_INGEST_TOKEN`, `NOTIFICATION_INGEST_TOKEN`, and `NOTIFICATION_IDENTITY_TOKEN`. You can generate a random value with:

```powershell
& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Use different values for these tokens. Keep `.env` private and out of GitHub. Notifications are **off by default**; set `NOTIFICATIONS_ENABLED=true` once their required keys and service are configured.

**2. Create the database tables (on a new database):**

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

For an *existing* database, make a backup and review the migration instructions in [`docs/majd-services/schema.md`](docs/majd-services/schema.md) before changing its tables. To create a first administrator safely, run:

```powershell
& .\.venv\Scripts\python.exe -m flask --app 'app:create_app' create-admin
```

Follow the interactive prompts. Never share the password.

**3. Start each service in a separate PowerShell window** (all opened in the project folder). Start Audit and Identity first, then the others:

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

**Important:** These are **nine separate commands**, not a single script to paste into one terminal. Each running service occupies its terminal until you stop it. You can use `--port NUMBER` to change a port, but must also update any corresponding service URLs in `.env`.

## How to use the APIs in Postman

1. Import the appropriate **collection JSON file** from `postman/` and the matching environment JSON file. Collections for all nine services are provided.
2. Register a regular account or use an account created by the administrator. To log in, send `POST http://127.0.0.1:5000/TonyAbiHaidar/users/login` with JSON:

   ```json
   { "identifier": "your_username", "password": "your_password" }
   ```

3. Copy the `access_token` in the response. On protected requests, choose **Authorization → Bearer Token** in Postman and paste it (equivalent to `Authorization: Bearer YOUR_TOKEN`). Tokens normally expire after eight hours.
4. Try operations allowed for the account's role. For instance, administrators can add assets, regular users can report incidents, and analysts can update assigned incident investigations. You should receive a permission error if your role is not allowed.
5. See `postman/README.md` for which collection goes with which service and how to run the test scenarios. Imported example requests can modify the database; use development data.

**Example — report an incident** (as an Administrator or Regular User): send `POST` to `http://127.0.0.1:5008/TonyAbiHaidar/incidents` with a bearer token and the required incident fields specified in [`docs/security-services/users-assets-incidents-api.md`](docs/security-services/users-assets-incidents-api.md). The response includes the new incident's information. A later authorized request can assign it, add investigation notes, and advance its status in order: **Open → Under Investigation → Mitigated → Resolved → Closed**.

For exact request fields, sample responses, permitted roles, and errors, use the [API reference for Services 1–3](docs/security-services/users-assets-incidents-api.md), [Services 4–6](docs/security-services/api.md), and [Services 7–9](docs/majd-services/api.md).

## Database, security, and testing

- **Database:** SQLite; table creation, sample data, and example queries are in `database/`. The [database design guide](docs/security-services/database.md) includes the ER diagram, keys, and relationships. For a disposable sample database, use `python scripts/load_database.py --db instance/demo.db --sample --force`.
- **Security:** Passwords are stored as hashes; protected APIs require an access token; permissions are checked by role; input is validated; unauthorized requests and important actions can be audited. Audit records are designed to be non-editable.
- **Notifications:** Can be enabled with the configuration described above. Failed audit/notification delivery may be queued for retry; the [original technical documentation](docs/security-services/schema.md) explains the outbox limitation.
- **Automated tests:** Run `& .\.venv\Scripts\python.exe -B -m pytest tests -q -p no:cacheprovider` after installing dependencies.
- **Manual tests:** Use Postman collections and save actual request/response screenshots, including both successful and rejected requests, as required by the assignment.
- **Sphinx documentation:** Sources are in `docs/`. To build HTML documentation, install Sphinx if needed and use `sphinx-build -b html docs docs/_build/html`.

## Where to find everything

```text
app/                       Flask services and shared helpers
  services/                Code for all nine services
  common/                  Authentication and service communication
  database/                Database access used by Identity
database/                  Schema, sample records, example queries
docs/                      API guides, database/architecture notes, Sphinx docs
postman/                   Postman collections, environments, screenshots
scripts/                   Database helper scripts
tests/                     Automated tests
run_service.py             Starts any of the nine services
requirements*.txt          Python dependencies
.env.example               Example local configuration
```

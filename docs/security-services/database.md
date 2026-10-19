# Database design (Services 1-9)

The system uses SQLite (`instance/security.db` shared by the services; each service owns and writes only its own tables, other services reach that data through HTTP APIs). `database/schema.sql` contains the tables of all nine services (Services 7-9 by Majd Aboul Hosn included).

![ER diagram](er-diagram.png)

Vector version: [er-diagram.svg](er-diagram.svg) (source of truth is `database/schema.sql`).

## Deliverable files

| File | Purpose |
|---|---|
| `database/schema.sql` | Complete schema script (tables, PK/FK, CHECKs, indexes, audit and history triggers) |
| `database/sample_data.sql` | Illustrative rows for every table (all sample accounts use the password `SamplePassw0rd!2026`) |
| `database/queries.sql` | Queries used for the database screenshots (joins across every foreign key, `foreign_key_check`) |
| `scripts/load_database.py` | `python scripts/load_database.py --db instance/demo.db --sample` builds a database from the two scripts and verifies the foreign keys |
| `flask --app <service> init-db` | Creates each service's own tables inside the live database (same schema) |

## Tables

| Table | Service | Description | Primary key | Foreign keys |
|---|---|---|---|---|
| `users` | 1 Users | Accounts, role (Administrator, Security Analyst, Auditor, Regular User) and status (Active, Inactive, Suspended). `username` and `email` are unique and case-insensitive; passwords are salted hashes. | `id` | none |
| `sessions` | 1 Users | Bearer sessions; only the SHA-256 of the token is stored, 8-hour expiry. | `id` | `user_id` -> `users.id` ON DELETE CASCADE |
| `assets` | 2 Assets | IT assets with type, IP address, department, criticality and status. | `id` | `owner_id` -> `users.id` |
| `incidents` | 3 Incidents | Security incidents and their lifecycle status. | `id` | `reporter_id` -> `users.id` (RESTRICT); `asset_id` -> `assets.id` (RESTRICT); `assigned_analyst_id` -> `users.id` (nullable, RESTRICT) |
| `investigation_notes` | 3 Incidents | Analyst notes on an incident. | `id` | `incident_id` -> `incidents.id` (CASCADE); `analyst_id` -> `users.id` (RESTRICT) |
| `threats` | 4 Threats | Threat-intelligence indicators; `(threat_type, threat_value)` is unique. | `id` | none (standalone catalogue) |
| `logs` | 5 Audit Logs | Immutable security/audit events. | `id` | `user_id` -> `users.id` (nullable, ON DELETE SET NULL) |
| `vulnerabilities` | 7 Vulnerabilities | Findings on an asset with CVE id, CVSS score, severity, status and resolution date. | `id` | `asset_id` -> `assets.id` (RESTRICT) |
| `notification_events` | 8 Notifications | Receipts that make event ingestion idempotent. | `event_id` | none |
| `notifications` | 8 Notifications | Per-user notifications with Unread/Read status and read date. | `id` | `user_id` -> `users.id` ON DELETE CASCADE; `event_id` -> `notification_events.event_id` (nullable) |
| `playbooks` | 9 Playbooks | Response playbooks by incident category and severity; deleting soft-deletes (`deleted_at`). | `id` | `created_by` -> `users.id` (RESTRICT) |
| `response_actions` | 9 Playbooks | Ordered steps (`step_number` unique per playbook) with Pending / In Progress / Completed status. | `id` | `playbook_id` -> `playbooks.id`; `assigned_user_id` -> `users.id` (nullable) |
| `response_action_history` | 9 Playbooks | Append-only history of action status/assignment changes (update and delete triggers abort). | `id` | `action_id` -> `response_actions.id`; `assigned_user_id`, `changed_by` -> `users.id` |

Reports (Service 6) have no table: they are computed from the other services' APIs.

## Relationships

- one user **owns** many assets (`assets.owner_id`)
- one user **reports** many incidents (`incidents.reporter_id`); one analyst is **assigned** to many incidents (`incidents.assigned_analyst_id`, optional)
- one asset is **affected by** many incidents (`incidents.asset_id`)
- one incident has many investigation notes; each note is written by one analyst
- one asset has many **vulnerabilities** (`vulnerabilities.asset_id`)
- one user **receives** many notifications (`notifications.user_id`, deleted with the user)
- one user **creates** many playbooks; a playbook has many ordered response actions, each optionally assigned to a user and each with an append-only history
- one user has many sessions and appears as the actor in many audit logs (`logs.user_id`)

## Design decisions

- **Real foreign keys everywhere a row refers to a user, asset or incident**, with `PRAGMA foreign_keys = ON` on every connection, so the database rejects dangling references.
- **`logs.user_id` -> `users.id` (assignment's suggested "User ID (Foreign Key -> Users)")** with `ON DELETE SET NULL`: deleting an account never deletes or blocks on its audit history; the row stays and the actor becomes NULL (unknown failed logins also have NULL). The immutability trigger `logs_no_update` aborts any update except that FK action. If an event for an already-deleted user arrives late (outbox retry), the log is stored with `user_id` NULL and the description notes the missing actor. `init-db` for the audit service uses this FK form whenever the `users` table is in the same database, and upgrades an older `logs` table in place without losing rows; a standalone audit database (no `users` table) keeps a plain nullable column.
- **RESTRICT on incident/asset/note references**: an account, asset or incident that still has history cannot be deleted (the API answers `409`), which preserves investigation records.
- **CASCADE only for owned children** (`sessions`, `investigation_notes`, `notifications`: a user's notifications are private to that user and are removed with the account, so users can still be deleted).
- **CHECK constraints** mirror API validation (roles, statuses, severities, criticality, enumerated types) as a second line of defence; the API validates first and returns `400`.
- **Secrets**: only password hashes and token hashes are stored; no plaintext credentials.
- **Parameterized SQL only**, so search filters cannot inject SQL.
- **Indexes** on foreign-key and filter columns used by lookups (`idx_incidents_*`, `idx_logs_*`, `idx_threats_*`, `idx_sessions_user`).
- **Timestamps** are UTC ISO-8601 text (SQLite has no native datetime type).
- **One shared SQLite file, ownership by convention**: required by the team's setup; SQLite serializes writers, so each service keeps transactions short.

## Screenshots to take for the report

Load `database/schema.sql` + `database/sample_data.sql` into a database (`scripts/load_database.py`) and open it in an SQLite browser: (1) table list / structure, (2) the ER diagram above, (3) results of `database/queries.sql` queries 1-11, (4) `PRAGMA foreign_key_check` returning no rows.

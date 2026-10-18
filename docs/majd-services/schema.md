# Majd Aboul Hosn Service 7 persistence

The independently launched Service 7 owns vulnerabilities in the shared SQLite file
instance/security.db. Identity must initialize users/assets in that same file first.
Runtime asset validation uses HTTP; Service 7 does not read asset/user tables directly.
The database enforces the asset relationship independently of HTTP validation.

| Column | Definition |
|---|---|
| id | INTEGER PRIMARY KEY AUTOINCREMENT |
| title | Required bounded text |
| description | Required bounded text |
| cve_id | Required normalized CVE identifier; format validated in application |
| cvss_score | REAL NOT NULL, numeric CHECK between 0 and 10 |
| severity | TEXT enum Low/Medium/High/Critical |
| asset_id | INTEGER NOT NULL FK assets.id, ON DELETE RESTRICT |
| discovery_source | Required bounded text |
| status | TEXT enum, initially Open |
| created_at | Required normalized UTC timestamp |
| resolved_at | Nullable normalized UTC timestamp |

Resolved/Closed rows require a resolution time >= creation. Earlier states require NULL.
Lifecycle transitions and timestamp upper bounds are application rules; direct arbitrary SQL
is not the API. Indexes cover asset, CVE, severity, status, and creation ordering. Asset deletion
is blocked while referenced, using the existing Asset service's 409 handling.

init-db adds missing owned schema and preserves records; it does not silently migrate an
incompatible vulnerability schema. Repositories parameterize values and allowlist SQL columns.
Each write uses a transaction, with stale-row detection for updates.

Audit compatibility adds vulnerabilities to Python validation and fresh-table SQL. Existing
audit databases use the explicit migrate-service7 CLI, with a non-overwriting SQLite backup.
The transaction copies rows, preserves indexes/triggers and AUTOINCREMENT history, checks FKs,
and rolls back on failure. Unknown allowlists or inbound audit FKs require manual review.
Stop writers before migration. No migration is triggered by an HTTP request or app startup.

The existing working database is tracked by Git. Do not accidentally commit local sessions,
credentials, evidence data, backups, or producer outboxes. Supply schema scripts for review.

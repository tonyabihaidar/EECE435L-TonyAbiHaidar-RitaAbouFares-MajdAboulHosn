# Majd Aboul Hosn Service 7 API contract

Base URL: `http://127.0.0.1:5004/MajdAboulHosn/vulnerabilities`.
Authenticate with existing identity bearer sessions. Role names are the repository's
`Administrator`, `Security Analyst`, `Auditor`, `Regular User`.

| Method | Relative route | Roles | Result |
|---|---|---|---|
| POST | empty | Administrator | 201 stored record |
| GET | empty | Administrator, Analyst, Auditor | 200 paginated collection |
| GET | /{id} | Administrator, Analyst, Auditor | 200 record |
| PUT | /{id} | Administrator, Analyst | 200 updated record |
| GET | /search | Administrator, Analyst, Auditor | 200 filtered collection |
| DELETE | /{id} | Administrator | 200 deletion message |

Regular Users have no access. Roles are enforced before business operations.
Create requires `title` (1–255), `description` (1–4096), `cve_id` (up to 64),
`cvss_score` (finite JSON number 0–10; no booleans), `severity`, positive integer
`asset_id`, and `discovery_source` (1–255). Text is trimmed and NUL rejected.
CVE syntax is `CVE-YYYY-NNNN` with at least four sequence digits; normalized uppercase.
No external CVE existence check or invented score/severity correspondence is implied.
Repeated CVEs are allowed, including across affected assets and discovery events.

Create verifies the asset using authenticated GET /assets/{id}; database foreign keys also
guard concurrent asset deletion. Initial status is Open, created_at is server UTC,
resolved_at is null. Client-supplied ID, timestamps or initial status are rejected.

PUT accepts a nonempty subset of description, severity, cvss_score, status, resolved_at.
Only adjacent forward transitions are accepted:
Open → Under Investigation → In Progress → Resolved → Closed.
Repeated status updates, backward moves and skipped states return 400. Ordinary field edits
do not require a status change. Resolved automatically sets resolved_at; Closed retains it.
Explicit resolution times are allowed only in Resolved/Closed, must be RFC 3339 with timezone,
and fall between creation and now. Stored timestamps normalize to UTC, six fractional digits.
Concurrent changes detected against the previously read row return 409 instead of overwriting.

Search accepts exact cve_id, severity, asset_id, status filters combined with AND. Both collection
routes accept page (1–1,000,000) and page_size (1–500, default 100), ordered created_at DESC,id DESC.
Unknown/repeated parameters fail. Envelope: items, pagination {page,page_size,total,pages}, next
(relative URL or null). Empty results are 200. Pagination is not a distributed snapshot.

Severity: Low, Medium, High, Critical. IDs are positive signed 64-bit integers.
Responses expose all table columns described in schema.md. DELETE returns
`{"message":"Vulnerability deleted"}`. Errors use `{"status":"error","message":"..."}`.
400 invalid input/transition; 401 invalid/missing session; 403 forbidden role; 404 missing
record/asset; 405 unsupported method; 409 constraint/concurrent modification; 413 body too large;
502 malformed upstream data; 503 unavailable/uninitialized dependency/database; 504 timeout.
Non-integer URL IDs do not match the Flask integer route and return 404; zero is 400.

Mutation events: VULNERABILITY_CREATED, VULNERABILITY_UPDATED, VULNERABILITY_DELETED.
Authentication/role denials produce ACCESS_DENIED. Events use related_service=vulnerabilities.
Audit delivery uses the existing durable outbox and flush-audit; a queue outage is surfaced via
X-Audit-Delivery. Business commit and audit enqueue remain separate transactions, as in the
teammate runtime, so process crashes can lose an event between those steps.

Reports use the existing GET /RitaAbouFares/reports/vulnerabilities on port 5003, forwarding the
caller token and following next links. No direct report SQL or fabricated zero fallback is added.
See ../../postman/majd-service7.postman_collection.json for request bodies and execution order.

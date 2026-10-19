# API contract (Rita Abou Fares)

All examples below are illustrative request templates, not execution evidence. Authenticate public APIs using `Authorization: Bearer <actual access_token>` obtained from the existing Users login API. Internal event ingestion uses a separate private service credential.

At Rita's request, identity, threats, and audit use the same existing `instance/security.db` file. Their table ownership, ports, HTTP authentication, and report API communication remain unchanged. Reports do not read that file directly. Existing teammate records remain available through their owner APIs; a shared file does not bypass role checks. Earlier separate development files are retained locally rather than automatically imported by initialization.

Repository role strings are `Administrator`, `Security Analyst`, `Auditor`, and `Regular User`; they map to the assignment's Security Administrator and Regular Employee/User labels. In tables, **A** = Administrator, **S** = Security Analyst, **D** = Auditor. Regular Users have no access to these 18 APIs.

## Response and input rules

Threat/audit collection responses are `{"items":[...],"pagination":{"page":...,"page_size":...,"total":...,"pages":...},"next":<relative URL or null>}`. Defaults: page 1, page size 100; size range 1–500, page range 1–1,000,000. Empty results return 200 with `items: []`, total 0, and `next: null`. Record IDs are positive integers. Unknown/repeated collection query parameters, malformed/empty JSON, unknown body fields, and invalid values are rejected. Flask's integer route converter returns 404 for paths that do not match an integer ID; zero IDs are validation errors.

Single-record responses are JSON objects. Errors use `{"status":"error","message":"<reason>"}`. Common statuses: 400 validation; 401 missing/malformed/invalid/expired authentication; 403 authenticated but forbidden; 404 absent record/route; 405 unsupported method; 409 duplicate threat; 413 body over 1 MiB; 502 invalid upstream response; 503 missing/unavailable dependency or uninitialized database; 504 upstream timeout. Successful creates return 201, reads/updates/deletes return 200. DELETE returns a message object. No audit update API exists.

## Six Threat Intelligence APIs — port 5001

| Method | Full route | Roles | Body/query and result |
|---|---|---|---|
| POST | `/RitaAbouFares/threats` | A | Five required fields below; returns stored record including `id`, `date_added` |
| GET | `/RitaAbouFares/threats` | A,S,D | `page`, `page_size`; newest-first collection |
| GET | `/RitaAbouFares/threats/search` | A,S | Optional `threat_type`, `threat_value`, `severity`, `source`, pagination; matching collection |
| GET | `/RitaAbouFares/threats/{id}` | A,S,D | Existing positive ID; full record or 404 |
| PUT | `/RitaAbouFares/threats/{id}` | A | Nonempty subset of `description`, `severity`, `source`; updated record |
| DELETE | `/RitaAbouFares/threats/{id}` | A | Existing ID; deletes record or 404 |

Illustrative creation body:

```json
{"threat_type":"IP Address","threat_value":"192.0.2.10","description":"Training indicator","severity":"High","source":"Local exercise"}
```

Types are exactly `IP Address`, `Domain`, `File Hash`, `Malware Signature`, `Other Indicators`; severities are `Low`, `Medium`, `High`, `Critical`. Surrounding text whitespace is trimmed; NUL/blank/overlong strings fail. Value limit 2048, description 4096, source 255 characters. Type/severity are case-sensitive enums.

IP addresses accept IPv4/IPv6 and canonicalize with Python's IP parser. Networks, URLs, ports, and IPv6 zone IDs are rejected. Domains use lowercase ASCII DNS labels, 2+ labels, labels up to 63 characters, total up to 253, no leading/trailing label hyphens, and at most one optional trailing dot. International names must be supplied as ASCII punycode. IP literals and numeric final labels are rejected by this documented hostname policy. File hashes are hexadecimal MD5 (32), SHA-1 (40), or SHA-256 (64) characters, stored lowercase; these identify files and are not password-hashing choices. Other indicator/signature text preserves case after trimming. No indicator is resolved or fetched.

Creation enforces unique `(threat_type, canonical threat_value)` in SQLite, including concurrent duplicate attempts. Type/value and creation time cannot be updated. Search combines filters with AND: type/severity exact; value/source literal ASCII case-insensitive substrings. `%` and `_` have no wildcard meaning. Ordering is `date_added DESC, id DESC`. `/search` is static, and IDs use an integer converter.

Permission ambiguity: the general Auditor description permits threat search, but the service-specific matrix omits it. This implementation follows that matrix and denies Auditor search while allowing list/detail.

## Six Security Audit Logging APIs — port 5002

| Method | Full route | Roles | Body/query and result |
|---|---|---|---|
| POST | `/RitaAbouFares/logs` | A | `user_id`, `action`, `description`, `severity`, `related_service`; created log |
| GET | `/RitaAbouFares/logs` | A,D | Pagination only; newest-first collection |
| GET | `/RitaAbouFares/logs/search` | A,D,S | Filters below plus pagination; matching collection |
| GET | `/RitaAbouFares/logs/{id}` | A,D,S | Existing positive log ID; record or 404 |
| DELETE | `/RitaAbouFares/logs/{id}` | A | Existing log ID; deletion message or 404 |
| GET | `/RitaAbouFares/logs/user/{user_id}` | A,D | Positive user ID and pagination; historical collection, including 200 empty for unknown users |

Manual creation requires a JSON integer `user_id` confirmed through the identity service. Supply the actual ID returned by that service. `action` is nonempty text up to 100 characters; description up to 2000. Severities are exactly `Information`, `Warning`, `Error`, `Critical`. Related services are exactly `users`, `assets`, `incidents`, `threats`, `reports`, `audit`. Public callers cannot supply timestamps/event IDs. The server generates them. Records expose `id`, `user_id`, `action`, `description`, `timestamp`, `severity`, `related_service`, and `event_id`.

Search accepts `user_id`, `action`, `severity`, `related_service`, and either `date` or `from`/`to`. All filters combine with AND; action is an exact case-sensitive match. `date=2026-10-15` means the UTC calendar day `[2026-10-15T00:00:00Z, 2026-10-16T00:00:00Z)`. A range's start is inclusive and end exclusive; either boundary may be supplied, and if both exist start must precede end. Reject a `date` combined with range parameters.

Timestamp input requires complete RFC 3339 date/time including seconds, `T`, and either `Z` or explicit `±HH:MM`; optional fractional seconds have 1–6 digits. For example `2026-10-15T03:00:00+03:00` is UTC midnight. Offset-free timestamps and invalid dates/ranges fail with 400. Audit storage normalizes to UTC with six fractional digits. Ordering is `timestamp DESC, id DESC`.

By-user retrieval does not assert that an account currently exists: it filters historical logs, retaining deleted-actor references. A positive nonexistent user ID and a current user with no logs both return 200 empty. Manual POST's current-user lookup is deliberately stricter. `logs.user_id` remains a logical, nullable actor reference rather than a physical FK, even though the shared file could support one; this intentional historical-retention choice is documented against the assignment's FK suggestion in `schema.md`. Records cannot be updated, including direct SQL UPDATE enforced by a trigger.

Permission ambiguity: the search prose lists administrators/auditors, but the matrix includes Analysts. This implementation follows the matrix. Analysts cannot use the all-logs or by-user route.

### Trusted automatic ingestion — additional integration route

`POST /RitaAbouFares/internal/logs` requires `X-Service-Token` matching `AUDIT_INGEST_TOKEN` in constant time. A public Bearer token alone is insufficient. The body must contain `event_id` (hyphenated UUID), nullable/positive `user_id`, `action`, `description`, `timestamp`, `severity`, and `related_service`. Missing configuration gives 503; missing/wrong credentials give 401. First insert returns 201; retrying the same event UUID returns the unchanged original with 200. No additional user lookup is performed for trusted historical events, so unknown failed-login actors and deleted accounts need no invented user.

Producers record only allowlisted event fields. Hooks generate `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `USER_CREATED`, `USER_UPDATED`, `USER_DELETED`, `ASSET_CREATED`, `ASSET_UPDATED`, `ASSET_DELETED`, `THREAT_CREATED`, `THREAT_UPDATED`, `THREAT_DELETED`, and `ACCESS_DENIED`. The teammate's registered Incident service also produces `INCIDENT_CREATED`, `INCIDENT_ASSIGNED`, `INCIDENT_STATUS_CHANGED`, and `INCIDENT_NOTE_ADDED` through Rita's integration hook. Descriptions reference the actual incident ID, including note responses whose own `id` identifies the note; incident permission denials use `related_service=incidents`. Failed login actors are nullable; passwords, credentials, raw bodies, and tokens are never included by hooks. An existing endpoint's future role change can generate `ROLE_CHANGED` by comparing old/new roles; no role-change API is added.

Events enter each producer's local durable outbox before delivery. Audit outages do not roll back a successful business change: failed delivery remains queued with `X-Audit-Delivery: queued`; outbox persistence failure logs the loss and returns `X-Audit-Delivery: failed`. Immediate successful delivery needs no queued marker. Recovery is explicit with that producer's `flush-audit` CLI, not a hidden background scheduler. Audits are not in the same transaction as business writes, so a process crash between those steps remains a limitation. Introspection requests and internal ingestion are not recursively audited; failed internal service authentication also creates no recursive event.

## Six Security Reports APIs — port 5003

All six allow A and D only, have no body, and generate live all-record reports. No query-based report filtering is implemented; send these requests without query parameters. They do not promise a distributed snapshot. Each response includes `generated_at` (UTC).

| Method | Full route | Result fields beyond `generated_at` |
|---|---|---|
| GET | `/RitaAbouFares/reports/summary` | `total_users`, `total_assets`, `total_incidents`, `open_incidents`, `total_threats`, `critical_threats`, `recent_activities`, `recent_window` |
| GET | `/RitaAbouFares/reports/incidents` | `total_incidents`, `incidents_by_severity`, `incidents_by_status` |
| GET | `/RitaAbouFares/reports/assets` | `total_assets`, `critical_assets`, `assets_by_type` |
| GET | `/RitaAbouFares/reports/threats` | `total_threats`, `threats_by_severity`, `threats_by_type`, `recent_threats`, `recent_window` |
| GET | `/RitaAbouFares/reports/vulnerabilities` | `total_vulnerabilities`, `vulnerabilities_by_severity`, `vulnerabilities_by_status`, `critical_vulnerabilities`, `critical_vulnerability_count` |
| GET | `/RitaAbouFares/reports/activity` | `total_activities`, `login_attempts`, `failed_login_attempts`, `most_performed_actions` |

Counts cover every record returned by the caller-authorized upstream collection, including all pages. `open_incidents` means exactly status `Open`; critical means exactly `Critical`. Known zero-count categories appear only after a successful collection read. Recent means the seven days ending at this report's captured `generated_at`, with **both endpoints inclusive**. Recent entries sort by actual parsed timestamp descending, then ID descending. Future-dated entries are excluded. Audit search ranges deliberately use an exclusive end; report recent windows instead expose `inclusive: true`.

Activity counts every audit record as one activity, including anonymous failed logins and manual entries. Login attempts are the number of `LOGIN_SUCCESS` plus `LOGIN_FAILURE` actions; failures count `LOGIN_FAILURE`. Other similarly named actions are not treated as login events. Most-performed actions sort by descending count, then ascending action name, without an arbitrary top-N cutoff. The report describes retained audit history; administrator deletion changes its totals.

HTTP calls forward the caller's Bearer token and preserve upstream permission failures. Arrays and `{items:[...], next:<URL or null>}` are supported. Following `next` must retain the configured scheme/host/path; cycles, invalid records, repeated record IDs, invalid enum/timestamp data, malformed envelopes, or 1000-page exhaustion fail explicitly. Each response is capped at 8 MiB and calls use configured `HTTP_TIMEOUT` (default 2 seconds; valid >0 and ≤30). Credentials are never forwarded through redirects. Collection reads occur sequentially, so concurrent writes can change the underlying data between sources.

### Real Incident integration and missing Vulnerability contract

`INCIDENTS_API_URL` defaults to `http://127.0.0.1:5008/TonyAbiHaidar/incidents`. This is the teammate's real `GET /TonyAbiHaidar/incidents` route, served by the Incidents process. It permits Administrators and Auditors using the existing bearer session and returns a complete bare array. Records provide unique positive integer `id`, `severity`, and `status`, matching report validation without a synthetic adapter or direct database read. Incident/summary reports normally return 200 when their configured dependencies succeed. A real empty collection yields valid zero counts; an unavailable service still yields an error.

The six teammate routes are `POST /incidents`, `GET /incidents`, `GET /incidents/{id}`, `PUT /incidents/{id}/assign`, `PUT /incidents/{id}/status`, and `POST /incidents/{id}/notes`. Creation accepts `title`, `description`, `category`, `severity`, `asset_id`, and optional `reporter_id` defaulting to the actor. Assignment requires `analyst_id`; status updates require `status`; notes require `content`. Reports consume the read collection only. The teammate enforces `Open → Under Investigation → Mitigated → Resolved → Closed`, active Analyst assignment, and assigned-analyst/own-reporter visibility. Incident detail includes `investigation_notes`. Existing incident routes do not yet include their responsible student's name; ownership/compliance remains with that teammate.

`VULNERABILITIES_API_URL` remains unconfigured until a real teammate service exists. Its collection must permit Administrators and Auditors and provide unique positive integer `id`, severity from `Low`, `Medium`, `High`, `Critical`, and status from `Open`, `Under Investigation`, `In Progress`, `Resolved`, `Closed`. It may use a complete bare array or `{items,next}` pages through `next:null`. Critical records are returned unchanged and ordered by ID. No vulnerability database or endpoints are implemented here. Blank/unreachable/absent dependency APIs give 503, HTTP timeouts 504, invalid data/other upstream failures 502, and upstream authentication/permission failures 401/403. These same errors apply if the normally available Incident API becomes misconfigured or unavailable; incomplete totals are never returned as complete.

### Identity integration contract — port 5000

Added `GET /RitaAbouFares/identity` validates the existing session and returns only `id`, `role`, and `account_status` to any valid active user. Added `GET /RitaAbouFares/identity/users/{id}` supports A/D user existence validation and returns those limited fields or 404. Rita services call these endpoints over HTTP and never query identity tables. The existing password hashing, eight-hour bearer sessions, protected user routes, and identity-owned session checks remain in use.

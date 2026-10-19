# Security Services API Verification

## Services 7?9

Import the collection and matching environment for the service being tested:

| Service | Collection | Environment | API documentation |
|---|---|---|---|
| 7 | `majd-service7.postman_collection.json` | `majd-service7.postman_environment.json` | [Vulnerabilities](../docs/majd-services/api.md) |
| 8 | `majd-service8.postman_collection.json` | `majd-service8.postman_environment.json` | [Notifications](../docs/majd-services/service8.md) |
| 9 | `majd-service9.postman_collection.json` | `majd-service9.postman_environment.json` | [Playbooks](../docs/majd-services/service9.md) |

Select the matching environment and supply existing account credentials privately. Login and
creation scripts capture actual tokens and IDs. Templates contain blank credentials.
Send requests individually in folder order; save before/after evidence before advancing status
or deleting newly created test records. Do not delete existing teammate records.

The collections include success and negative cases. Screenshot labels are organizational aids,
not a professor-specified screenshot count. Submit actual request/response and database evidence
covering the assignment, with student name and operation captions. Never include secrets.
Service 9 deletion retains history. The Service 7 collection also exercises report/audit integration;
Service 8 includes a real incident-assignment notification scenario.

For the existing Rita collection, set private `expected_vulnerabilities_status=200` and
`vulnerabilities_collection_url=http://127.0.0.1:5004/MajdAboulHosn/vulnerabilities` after configuring
and starting Service 7. Keep the unavailable-dependency scenario at 503 when intentionally testing it.

The collections cover the 18 public endpoints for Threat Intelligence, Security Audit Logging, and Security Reports, including successful requests and expected validation, authentication, permission, duplicate, missing-resource, and immutable-operation errors.

## Collections

- `security-services.postman_collection.json`: 76 requests for core endpoint verification.
- `security-services-evidence.postman_collection.json`: 101 requests, including the core collection and supplemental threat types, source operations, automatic audit events, date boundaries, pagination, and report comparisons.
- `local.postman_environment.json`: local environment template with blank credentials.

Import one collection and the environment, select **Security Services — Local**, and follow the numbered folders in order. The expanded collection already contains the core requests; running both is unnecessary for one verification sequence.

## Prerequisites

Follow the root README to initialize the database and start audit, identity, threats, and reports on ports 5002, 5000, 5001, and 5003. Configure a matching private `AUDIT_INGEST_TOKEN` for automatic event delivery. Use a development database suitable for verification writes.

Fill only private local environment values:

| Variable | Value |
|---|---|
| `admin_identifier` | Existing administrator username or email |
| `admin_password` | Administrator password |
| `test_password` | Verification-account password of at least 12 characters |
| `identity_base`, `threats_base`, `audit_base`, `reports_base` | Service origins, without route paths |
| `incidents_collection_url` | Actual incident collection URL; default `http://127.0.0.1:5008/TonyAbiHaidar/incidents` |
| `expected_summary_status`, `expected_incidents_status` | `200` when the real incident dependency is available |
| `expected_vulnerabilities_status` | `503` until the real vulnerability service is integrated |

For the expanded collection, add `evidence_file_sha256` privately before each complete run. Generate a fresh benign local file and calculate its actual SHA-256:

```powershell
$EvidenceFile = Join-Path $env:TEMP ('security-lab-' + [guid]::NewGuid().ToString() + '.txt')
Set-Content -LiteralPath $EvidenceFile -Value ('Benign evidence ' + [DateTimeOffset]::UtcNow.ToString('o'))
(Get-FileHash -LiteralPath $EvidenceFile -Algorithm SHA256).Hash.ToLowerInvariant()
```

The hash represents benign lab input, not a claim of malicious content. Reusing an already stored indicator correctly returns `409`, so it cannot demonstrate another successful creation.

## Execution order

1. Bootstrap logs in and creates verification roles and a never-login account. Tokens and IDs come from actual API responses and are stored in collection variables.
2. Threat requests create, read, search, and update the returned indicator and test error cases.
3. Audit requests create a manual record and test reads, searches, user histories, automatic events, permissions, and immutability.
4. Report permission checks generate their own audit events. Finish them before collecting calculation baselines.
5. In the expanded collection, run the supplemental source operations and audit/date checks in order.
6. Capture all actual data baselines, then generate reports without intervening writes, failed logins, denied requests, or audit replay.
7. Cleanup deletes only the returned primary threat and manual log and checks missing-resource responses.

Do not restart bootstrap halfway through a sequence; it replaces captured IDs and tokens. Verification accounts and supplemental incident/threat records remain for history and evidence. Repeated runs can change legitimate counts and assertion totals. The collection does not select existing teammate records for cleanup.

## Expected behavior

Expected error responses can pass assertions. Auditor threat search is denied under the service-specific matrix; Analyst audit search is permitted; Analysts and Regular Users cannot generate reports.

Audit `date=YYYY-MM-DD` selects a UTC day. Offset-aware `from` is inclusive and `to` exclusive. Threat reports use a seven-day UTC recent window. All report comparisons follow available pagination and use actual baseline records.

Unavailable dependencies must return explicit errors rather than invented zero totals. The vulnerability `503` verifies missing-dependency handling and does not establish successful vulnerability aggregation. After real integration, configure the vulnerability URL and change the expected status to `200`.

To test threat dependency failure, finish normal comparisons first, stop only the threat process, set `expected_threat_dependency_status=503`, and send the dedicated dependency-check request. Restart threats and restore `200` afterwards. Timeouts (`504`) and malformed upstream data (`502`) require a real controlled condition; the collection cannot manufacture those conditions by changing an expected status.

## Evidence and exports

Record the actual run date, request/assertion totals, failures, and blocked dependencies. Distinguish manual Postman sends, native Runner execution, Newman execution, and saved examples. Importing or parsing a collection does not execute it.

Capture the method, route, relevant input, status, and readable response. Hide credentials and tokens. Clear populated credentials, captured tokens, IDs, baselines, and sensitive saved responses from submission copies. Keep the committed environment template blank.

## Users, Assets and Incidents collections (Tony Abi Haidar)

- `UserServiceAPI.json` (Users, port 5000), `AssetServiceAPI.json` (Assets, port 5007) and `IncidentServiceAPI.json` (Incidents, port 5008). Every request has a description (purpose and expected status) and a test asserting that status; error cases also assert the standard error body.
- Users and Assets are self-contained: run them top to bottom (Collection Runner or `newman run postman/UserServiceAPI.json -e postman/local.postman_environment.json`). They log in with `admin_identifier` / `admin_password`, create their own throw-away users (names contain a per-run id) and store tokens in collection variables. Set `admin_identifier`, `admin_password` and `test_password` in the environment; no passwords are stored in the files.
- Incidents needs fixtures on a fresh database; create them with `python scripts/seed_incident_fixtures.py --admin-password <admin> --password <test password>` and then run the collection once (lifecycle requests are stateful).
- Verified with Newman against the running services: Users 65 assertions, Assets 55, Incidents 68, all passing.

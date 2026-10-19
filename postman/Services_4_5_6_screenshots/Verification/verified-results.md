# Verified results reconciliation

This reconciliation reads the actual final Newman execution export and opens the shared SQLite database read-only. It contains aggregate evidence only. It did not rerun services, tests, Postman requests, or Newman.

Final run: **101 top-level requests, 141 HTTP requests including pagination, 321 assertions, zero failures**. UTC interval: 2026-10-16T10:12:44.662Z to 2026-10-16T10:13:13.559Z.
Python evidence: **119 parent tests plus 181 subtests passed**, with 0 failures, 0 errors and 0 skipped. JUnit's 300 entries include both parent tests and subtests; they are not 300 parent tests. Recorded console duration: 64.97 seconds; JUnit suite duration: 64.240 seconds.

## Reports and source APIs before cleanup

Every comparison below uses the captured source API records from the same final verification sequence, including all recorded pagination pages. All aggregate, grouping, login and recent-membership checks passed.

The synchronously captured precleanup SQLite snapshot independently matches all five source collection totals, threat/incident/asset classifications and activity action counts. It was captured before the cleanup folder changed those records.

| Measure                                 | Captured value |
| --------------------------------------- | -------------: |
| Users                                   |             28 |
| Assets                                  |              5 |
| Incidents / open                        |          8 / 4 |
| Threats / critical                      |         18 / 7 |
| Recent threats, seven-day report window |             18 |
| Activities                              |            204 |
| Login attempts / failures               |        34 / 11 |
| Recent security activities              |            204 |

Precleanup report groupings:

- Threat severity: `{"Critical": 7, "High": 4, "Low": 4, "Medium": 3}`.
- Threat type: `{"Domain": 3, "File Hash": 3, "IP Address": 4, "Malware Signature": 4, "Other Indicators": 4}`.
- Incident severity: `{"Critical": 1, "High": 5, "Low": 1, "Medium": 1}`.
- Incident status: `{"Closed": 0, "Mitigated": 0, "Open": 4, "Resolved": 0, "Under Investigation": 4}`.
- Assets by type: `{"Application": 0, "Cloud Resource": 0, "Database": 0, "Network Device": 1, "Server": 4, "Workstation": 0}`; critical assets: 3.

## Database after cleanup

Read-only snapshot of `instance/security.db` captured at 2026-10-16T10:16:38.022776Z UTC. These counts describe a later instant than the report responses.

| Table               | Current rows |
| ------------------- | -----------: |
| users               |           28 |
| sessions            |           39 |
| assets              |            5 |
| incidents           |            8 |
| investigation_notes |            4 |
| threats             |           17 |
| logs                |          204 |

Postcleanup minus precleanup source totals: `{"assets": 0, "incidents": 0, "logs": 0, "threats": -1, "users": 0}`.
Current threat severity groups: `{"Critical": 6, "High": 4, "Low": 4, "Medium": 3}`.
All retained threats kept their baseline severity. Cleanup removed 1 threat classified as `{"Critical": 1}`, so the critical-threat group changed from 7 before cleanup to 6 afterward.
Audit record changes: 1 removed event (1 manual) and 1 added event; recognized added actions are `{"THREAT_DELETED": 1}`. Net count change: +0.
Do not call later activity totals a report discrepancy: cleanup, automatic deletion auditing and subsequent manual requests change the log dataset. Exact request timestamps and known threat-update event times are retained in `reconciliation.json`.

## Automatic events and remaining dependency

Automatic action types actually recorded within the final run interval: LOGIN_SUCCESS, LOGIN_FAILURE, USER_CREATED, USER_UPDATED, USER_DELETED, ASSET_CREATED, ASSET_UPDATED, ASSET_DELETED, INCIDENT_CREATED, INCIDENT_ASSIGNED, INCIDENT_STATUS_CHANGED, INCIDENT_NOTE_ADDED, THREAT_CREATED, THREAT_UPDATED, THREAT_DELETED, ACCESS_DENIED.
`ROLE_CHANGED` has 0 precleanup events and 0 events in the current database. No public role-changing operation exists, so role-change execution is not claimed.
The vulnerability report actually returned HTTP 503: `vulnerabilities dependency is not configured`. No vulnerability service, records or successful report was invented.

The earlier failed network attempt, partial 61-request scope/export run, malformed supplemental request attempt and duplicate benign-hash rerun remain preserved in their original subfolders. They are not included in the final zero-failure claim.

The earlier successful 101-request run with 131 HTTP requests and 306 assertions is superseded by the current 141-HTTP/321-assertion run. Real records accumulated between runs, increasing pagination. The former export serialized mutable Newman objects too late; the current primary evidence copies request and response strings immediately on each request event, preserves different page numbers and timestamps, and reconciles successfully with the precleanup database snapshot.

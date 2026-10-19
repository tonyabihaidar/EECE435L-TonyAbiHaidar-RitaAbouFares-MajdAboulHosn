# Majd Aboul Hosn Service 8 contract and implementation

Independent Flask app on port 5005, using the existing shared SQLite convention and HTTP identity
authentication. See [testing and attribution](testing.md).

## Six APIs

Prefix: `/MajdAboulHosn`. A = Administrator, S = Security Analyst, D = Auditor, U = Regular User.

| Method and route | Roles | Contract |
|---|---|---|
| POST /notifications | A | Required user_id,title,message,notification_type,severity; 201 record |
| GET /notifications/user/{user_id} | A,D; S/U own user ID | 200 collection; existing empty user yields items:[] |
| GET /notifications/{id} | A,D; S/U own records | 200 record; absent/not-owned ID yields 404 |
| PUT /notifications/{id}/read | A; S/U own records | Empty body or {}; 200 record; read timestamp set once |
| GET /notifications/search | A,D; S own records | Exact AND filters user_id,notification_type,severity,status |
| DELETE /notifications/{id} | A | 200 {message:Notification deleted}; missing ID 404 |

Types: Incident Assignment, Security Alert, System Notification, Threat Alert, Vulnerability Alert.
Severity uses Low, Medium, High, Critical (the assignment does not define another notification enum).
Status starts Unread; server-generated UTC created_at and nullable read_at. Clients cannot set ID,
status, timestamps, event ID or extra fields. title is trimmed 1–255; message 1–4096; no NUL.
IDs are positive signed 64-bit JSON integers; booleans/strings are rejected for body IDs.
Create verifies an active recipient by internal identity HTTP and uses a physical FK as a race guard.
Read history remains available for inactive recipients to Administrators/Auditors.

Collections use existing items/pagination/next format, created_at DESC,id DESC, page>=1 and
page_size 1–500 (default100). Unknown/repeated query parameters fail. Empty search yields 200.
Regular Users cannot search. Analyst searches always include their own user ID in SQL; explicit
other-user list/search requests yield403. Detail/read SQL is owner-scoped and uses a uniform404
for absent and not-owned IDs, preventing enumeration. Denials are audited. Read updates use
status='Unread' in SQL; repeats return the original read_at and do not generate duplicate read audits.

Errors follow {status:error,message:...}: 400 validation;401 invalid/missing auth;403 forbidden;
404 missing/not-owned;409 FK/event UUID conflict;413 excessive body;502 malformed dependency;
503 unavailable/unconfigured dependency/database;504 timeout. Existing JSON405 handler applies.

## Persistence and delivery

notifications contains id(PK), user_id(FK users, ON DELETE CASCADE: deleting an account removes its notifications; existing databases are upgraded in place by init-db), title,message,notification_type,severity,
status,created_at,read_at and nullable event_id(FK notification_events, RESTRICT). CHECK constraints
enforce values and coherent status/read dates. UNIQUE(event_id,user_id) prevents duplicates per
recipient. Indexes support user/creation order, type, severity and status. User deletion remains
blocked while referenced notifications exist; the existing User service returns409.

notification_events contains event_id(PK), canonical JSON payload, recipient_count and received_at.
An ingestion transaction creates the receipt and all recipient notifications together. A retry
with the same payload returns200 and the existing receipt without user lookups or new writes.
Reusing a UUID with different data returns409. Receipts survive public notification deletion, so
delivery replay cannot recreate a deliberately deleted message. There is no automatic receipt purge.

POST /MajdAboulHosn/internal/notification-events is a separate trusted route. Its exact body is
event_id(canonical UUID), kind, resource_id, severity, user_id(nullable for broadcast), timestamp
(RFC3339, not future). It requires X-Service-Token matching NOTIFICATION_INGEST_TOKEN; public bearer
tokens do not authorize it. First receipt201; duplicate200; response includes accepted:true,
event_id and recipient_count. Event producers are trusted to report actual committed source events.
The public creation API is independently Administrator-only.

Internal identity routes GET /MajdAboulHosn/internal/users/{id} and /alert-recipients require a
different NOTIFICATION_IDENTITY_TOKEN and return only id,role,account_status. They do not expand
public Analyst user-profile access. All automatic alert recipients come from the identity API.

| Successful source event | Type | Recipient |
|---|---|---|
| Active user registration | System Notification, Low | Created account |
| Incident assignment | Incident Assignment, incident severity | Assigned active Analyst |
| Critical incident creation | Security Alert | Active Administrators/Analysts |
| Critical threat creation or escalation to Critical | Threat Alert | Active Administrators/Analysts |
| Critical vulnerability creation or escalation to Critical | Vulnerability Alert | Active Administrators/Analysts |

Ordinary edits of an already-Critical record do not emit new alerts. An additional successful
assignment call is a new source event; HTTP delivery retries reuse the original UUID. Account
creation for Inactive/Suspended users emits no notification. No retroactive events or fake scans
are generated. Broadcast recipients are selected at first successful ingestion, not source-event
time; receipt retries retain the original delivered set/count.

NOTIFICATIONS_ENABLED defaults false. Explicitly enable after setup. Producer outboxes store only
event metadata; no bearer tokens, passwords or service keys. On delivery failure, business responses
remain successful with X-Notification-Delivery:queued; flush-notifications retries that producer's
queue. Failed local enqueue is logged and marked failed. Invalid acknowledgements do not clear the
queue. Recovery stops on the first failed event; deleted/inactive recipients or rejected events may
require operator review. Business commit and outbox enqueue are separate transactions, with a crash
window; this is not an exactly-once source transaction guarantee. Database-lock errors remain errors.

Audit names: NOTIFICATION_CREATED, NOTIFICATION_READ, NOTIFICATION_DELETED,
NOTIFICATION_EVENT_CREATED, ACCESS_DENIED; related_service=notifications. Internal service auth
denials also produce ACCESS_DENIED. Audit delivery uses the existing audit outbox and its existing
crash-window limitations. No notification-to-notification hooks or recursive alert generation exist.

## Necessary cross-service modifications

- Identity factory registers minimal internal identity routes and successful account hooks; the separate Incidents factory installs incident hooks.
  Incident service/repository/routes remain unchanged.
- Threat/Vulnerability services add post-success Critical hooks; ordinary response contracts remain.
- Shared runtime loads notification configuration and installs retry CLI/header handling. TESTING
  defaults event emission off unless explicitly enabled by a test, protecting live local services.
- Audit validation/schema accepts notifications; explicit migrate-service8 backs up and preserves old
  rows, indexes, sequence and immutability trigger. It also supports pre-Service7 audit schemas.
- Launcher adds notifications:5005; .env.example contains blank keys and disabled opt-in.

See ../../postman/majd-service8.postman_collection.json for request bodies and execution order.

Incident notification delivery runs on port 5008; use its flush-notifications CLI for incident retries. Identity remains on 5000 and assets on 5007. Public routes use /TonyAbiHaidar/users, /TonyAbiHaidar/assets and /TonyAbiHaidar/incidents.

# Majd Aboul Hosn Service 9 contract and design

The official Sprint1 Service9 specifies six APIs for playbooks and response actions, ordered
steps, assigned users, completion tracking and preserved action execution history. It does not
specify a playbook status enum, an execute endpoint, incident foreign key, automation scripts,
mandatory step-by-step execution gating, or playbook notification triggers. None are added.

The role matrix permits Analysts to add actions, although that endpoint's prose mentions only
Administrators. The implementation follows the explicit role matrix and the user's approved plan.

## API contract

Origin http://127.0.0.1:5006; prefix /MajdAboulHosn. Existing bearer sessions authenticate via HTTP.
A = Administrator, S = Security Analyst, D = Auditor. Regular Users have no public API access.

| Method and path after prefix | Roles | Body / result |
|---|---|---|
| POST /playbooks | A | name,description,incident_category,severity;201 stored record with actions:[] |
| GET /playbooks | A,S,D | page/page_size;200 items/pagination/next envelope |
| GET /playbooks/{id} | A,S,D | 200 full playbook including ordered actions and each action's history |
| POST /playbooks/{id}/actions | A,S | action_description,step_number; optional assigned_user_id;201 action/history |
| PUT /actions/{id}/status | A,S | nonempty subset status,assigned_user_id,completed_at;200 action/history |
| DELETE /playbooks/{id} | A | 200 message: Playbook deleted; action history retained |

The returned creator is derived from authenticated identity, never a caller-supplied ID.
No ID, created_at, initial action status or history can be supplied by clients. Text is trimmed,
NUL rejected, and bounds are name255, description/action_description4096, incident_category100.
The assignment provides no closed incident-category list: any nonblank bounded category is valid.
Severity values match the project: Low, Medium, High, Critical.

Step numbers are positive signed64-bit JSON integers (no booleans/strings/fractions), unique
within a playbook. Gaps are allowed. Retrieval orders by step_number then id; insertion order
does not define response order. There is no rule that earlier actions must finish before later ones.

Actions start Pending. The approved implementation policy is Pending → In Progress → Completed,
with skipped/backward transitions rejected400. This transition policy is an implementation decision;
the assignment lists the three states but does not supply a separate transition matrix. Repeating
the current status is idempotent; it preserves completion time and adds no duplicate history/audit.
Assigned user is optional (null allowed); assignment is not mandatory before progress. Supplied
assignees must exist and be active. The specification does not restrict assignee role, so any active
user may be referenced; that does not grant them API permission. No assignment-only ownership
restriction is imposed on Analyst updates because none is specified.

Completion sets completed_at automatically unless the caller supplies a valid timestamp on a
Completed action. Explicit timestamps require RFC3339 timezone and must be between action creation
and now. Non-Completed actions cannot have a completion date. Stored timestamps use UTC with six
fractional digits. Assignment/date corrections are recorded as new history snapshots.

Collection ordering is created_at DESC,id DESC. Existing pagination defaults page1/page_size100,
page_size1–500 and page1–1000000; unsupported/repeated parameters fail400. Empty results return200.
Response actions expose id,playbook_id,action_description,step_number,status,assigned_user_id,
completed_at,created_at,history. History exposes id,action_id,status,assigned_user_id,completed_at,
changed_by,changed_at. Playbook deleted_at and action revision are internal.

Errors follow {status:error,message:...}. 400 validation;401 missing/invalid authentication;
403 role denial;404 missing/deleted resource;409 duplicate step, concurrent update or FK conflict;
413 oversized body;502 malformed identity;503 unavailable/unconfigured identity/database;
504 upstream timeout. Unsupported methods405; non-integer route IDs404; zero/oversized integer IDs400.

## Data design and preservation

- playbooks: id PK, name,description,incident_category,severity,created_by FK users RESTRICT,
  created_at,nullable deleted_at.
- response_actions: id PK,playbook_id FK playbooks RESTRICT,action_description,step_number,
  status,assigned_user_id nullable FK users RESTRICT,completed_at,created_at,internal revision.
  UNIQUE(playbook_id,step_number), enum/numeric/date-coherence CHECKs.
- response_action_history: id PK,action_id FK actions RESTRICT,status,assigned_user_id FK users
  RESTRICT,completed_at,changed_by FK users RESTRICT,changed_at. SQLite triggers reject UPDATE
  and DELETE of historical records.

Relationships: User1→many Playbooks; Playbook1→many Actions; User1→many assigned Actions;
Action1→many History entries; User1→many recorded History changes. Every related user is retained
by RESTRICT; existing User service responds409 when deleting a referenced account.

Schema relationship diagram (each arrow represents one referenced row to many referencing rows):

```text
users.id ──created_by──────────> playbooks.id
                                  │
                                  └──playbook_id──> response_actions.id
users.id ──assigned_user_id────────────────────────>       │
                                                         └──action_id──> response_action_history.id
users.id ──assigned_user_id / changed_by─────────────────────────────────>
```

All foreign keys shown use ON DELETE RESTRICT; soft deletion changes only playbooks.deleted_at.

Soft deletion preserves the playbook row/actions/history while excluding it from public list/detail
and preventing further action additions/updates. This is a design choice satisfying both deletion
and history preservation; it is documented rather than misrepresented as physical record erasure.
No existing Service1–8 records are changed by playbook operations.

Repository transactions atomically store action creation/update and its history. BEGIN IMMEDIATE
serializes writes and checks the parent is still active. A revision check rejects stale updates409.
History failure rolls back the action mutation. SQL values are parameterized and mutable columns
allowlisted. Collection/detail reads are not guaranteed snapshots during concurrent writes.

## Integrations and initialization

new_app, require_roles, validation, errors, pagination, get_db and audit_event are reused unchanged.
Assignees are checked by authenticated GET /MajdAboulHosn/internal/users/{id} using the existing
Service8 NOTIFICATION_IDENTITY_URL/TOKEN. Only minimal user metadata is returned; Analysts do not
gain public user-profile access. No Service7/8 code is refactored or modified for this integration.

Audit related_service=playbooks. Events: PLAYBOOK_CREATED, PLAYBOOK_ACTION_ADDED,
PLAYBOOK_ACTION_UPDATED, PLAYBOOK_DELETED, ACCESS_DENIED. Internal audit retries use the existing
durable outbox/flush-audit and expose queued/failed delivery. The preexisting separate business
commit and audit enqueue crash window remains; local action history is in the business transaction.

Service9 init-db requires --backup and an existing shared identity database/users table. It inspects
expected schema objects, rejects incompatible definitions, backs up before creating missing objects,
and commits new tables/indexes/triggers transactionally. FK errors roll back creation. Compatible
reruns are no-ops. No startup/HTTP request migrates schema. Audit's explicit migrate-service9 backs
up before extending its CHECK; prior migration commands remain compatible with the new allowlist.

## Existing-database setup

Skip initialization if the existing schema is already configured. Otherwise stop all project
writers first. These commands require an existing identity database and back up before changes.
Do not reset the database or recreate accounts.

```powershell
$Service9Stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$env:PLAYBOOKS_DATABASE = (Resolve-Path -LiteralPath '.\instance\security.db').Path
$env:AUDIT_DATABASE = $env:PLAYBOOKS_DATABASE
python -B -m flask --app app.services.playbooks:create_app init-db --backup ".\backups\pre-service9-$Service9Stamp.db"
if ($LASTEXITCODE -ne 0) { throw 'Service 9 initialization failed' }
python -B -m flask --app app.services.audit_logs:create_app migrate-service9 --backup ".\backups\audit-pre-service9-$Service9Stamp.db"
if ($LASTEXITCODE -ne 0) { throw 'Audit migration failed' }
```

Start `python -B run_service.py audit`, `python -B run_service.py identity`, and
`python -B run_service.py playbooks` in separate repository-root terminals. For the playbook
terminal set `PLAYBOOKS_DATABASE` to the existing shared database and `PLAYBOOKS_AUDIT_OUTBOX`
to `instance/majd-playbooks-audit.db`. Existing identity/audit configuration is required.

Import the Service 9 collection and blank environment from `postman/`. Use existing accounts;
enter credentials only in private local values. Login scripts save tokens and user IDs.
Send requests individually, preserving Pending and In Progress evidence before completion,
and all required evidence before deleting the newly created lab playbook. Never use teammate
records for destructive test requests. See [testing](testing.md) for automated verification.

See [testing and attribution](testing.md).

Identity login now uses /TonyAbiHaidar/users/login on port 5000. Assets and Incidents run separately on ports 5007 and 5008. Existing private environment URL settings must match these routes when running the integrated main branch.

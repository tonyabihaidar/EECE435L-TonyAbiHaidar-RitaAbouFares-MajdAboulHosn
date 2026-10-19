# API documentation - Users, Assets and Incidents (Tony Abi Haidar)

Services 1-3 of the Security Incident Detection and Response Management System. Rita Abou Fares' services (4-6) are documented in [api.md](api.md).

| Service | Base URL (local) | Route prefix |
|---|---|---|
| 1 Users / Identity | `http://127.0.0.1:5000` | `/TonyAbiHaidar/users` |
| 2 Assets | `http://127.0.0.1:5007` | `/TonyAbiHaidar/assets` |
| 3 Incidents | `http://127.0.0.1:5008` | `/TonyAbiHaidar/incidents` |

## Conventions

- **Authentication:** `Authorization: Bearer <access_token>` from `POST /TonyAbiHaidar/users/login`. Assets and Incidents validate the token by calling the Users service over HTTP.
- **Content type:** JSON requests send `Content-Type: application/json`.
- **Errors:** every error is `{"status": "error", "message": "..."}` with the HTTP status shown per endpoint. Typical examples:

  | Status | Example body |
  |---|---|
  | 400 | `{"message": "Missing required fields: asset_type, criticality, department, ip_address, owner_id", "status": "error"}` |
  | 401 | `{"message": "Authentication required", "status": "error"}` |
  | 403 | `{"message": "Insufficient permissions", "status": "error"}` |
  | 404 | `{"message": "Asset not found", "status": "error"}` |

- **Audit:** successful writes, logins, denied access and role changes are sent to the Audit service (`USER_CREATED`, `USER_UPDATED`, `ROLE_CHANGED`, `USER_DELETED`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `ACCESS_DENIED`, `ASSET_*`, `INCIDENT_*`).
- **Internal route:** `GET /TonyAbiHaidar/assets/internal/{id}` is used by the Incidents service and requires the private `X-Service-Token`; it is not a public API.
- **Postman:** `postman/UserServiceAPI.json`, `AssetServiceAPI.json`, `IncidentServiceAPI.json` contain a described, tested request for every case below.
- Examples were captured from the running services.

### 1. Register User

| | |
|---|---|
| **Purpose** | Create a user account. Anonymous callers create Regular Users; an Administrator may create any role. |
| **Method / endpoint** | `POST /TonyAbiHaidar/users/register` |
| **Roles** | Anonymous (Regular User only) or Administrator (any role) |
| **Path / query parameters** | None |

**Request body**

```json
{
  "full_name": "Dana Doe",
  "username": "danadoe",
  "email": "dana@example.com",
  "password": "SecurePassword123!",
  "department": "Finance",
  "role": "Regular User"
}
```
Required: `full_name`, `username` (3-50 chars), `email`, `password` (>= 12 chars), `department`, `role`.

**Success response**

HTTP 201
```json
{
  "account_status": "Active",
  "created_at": "2026-10-18T18:14:24.678Z",
  "department": "Finance",
  "email": "dana@example.com",
  "full_name": "Dana Doe",
  "id": 11,
  "last_login_at": null,
  "role": "Regular User",
  "username": "danadoe"
}
```

**Error responses**

- `400` missing/invalid field (bad email, short password, unknown role)
- `403` privileged role requested without an Administrator token
- `409` username or email already exists

### 2. Login

| | |
|---|---|
| **Purpose** | Authenticate with username or e-mail and obtain an 8-hour bearer token (stored only as a hash). Suspended/inactive accounts are refused. |
| **Method / endpoint** | `POST /TonyAbiHaidar/users/login` |
| **Roles** | Anonymous |
| **Path / query parameters** | None |

**Request body**

```json
{
  "identifier": "admin",
  "password": "<password>"
}
```

**Success response**

HTTP 200
```json
{
  "access_token": "<opaque 43-character token>",
  "expires_at": "2026-10-19T02:14:24.536009+00:00",
  "token_type": "Bearer",
  "user": {
    "account_status": "Active",
    "created_at": "2026-10-18T18:09:28.933Z",
    "department": "IT",
    "email": "admin@example.com",
    "full_name": "Admin",
    "id": 1,
    "last_login_at": "2026-10-18T18:14:24.538629+00:00",
    "role": "Administrator",
    "username": "admin"
  }
}
```

**Error responses**

- `400` identifier or password missing
- `401` invalid credentials (a `LOGIN_FAILURE` audit event is recorded)
- `403` account is not active

### 3. List Users

| | |
|---|---|
| **Purpose** | Return the public profile of every user. |
| **Method / endpoint** | `GET /TonyAbiHaidar/users` |
| **Roles** | Administrator, Auditor |
| **Path / query parameters** | None |

**Request body**

None.

**Success response**

HTTP 200
```json
[
  {
    "account_status": "Active",
    "created_at": "2026-10-18T18:09:28.933Z",
    "department": "IT",
    "email": "admin@example.com",
    "full_name": "Admin",
    "id": 1,
    "last_login_at": "2026-10-18T18:14:24.538629+00:00",
    "role": "Administrator",
    "username": "admin"
  },
  {
    "account_status": "Active",
    "created_at": "2026-10-18T18:09:40.628Z",
    "department": "IT",
    "email": "johnsmith@example.com",
    "full_name": "johnsmith",
    "id": 2,
    "last_login_at": "2026-10-18T18:09:44.593759+00:00",
    "role": "Regular User",
    "username": "johnsmith"
  }
]
```
(truncated to two items)

**Error responses**

- `401` missing/invalid/expired token. 
- `403` role not allowed (an `ACCESS_DENIED` audit event is recorded)

### 4. Get User

| | |
|---|---|
| **Purpose** | Return one profile by username. Regular Users may read only their own. |
| **Method / endpoint** | `GET /TonyAbiHaidar/users/{username}` |
| **Roles** | Administrator, Auditor, Regular User (own profile) |
| **Path / query parameters** | `username` (path) |

**Request body**

None.

**Success response**

HTTP 200
```json
{
  "account_status": "Active",
  "created_at": "2026-10-18T18:14:24.678Z",
  "department": "Finance",
  "email": "dana@example.com",
  "full_name": "Dana Doe",
  "id": 11,
  "last_login_at": null,
  "role": "Regular User",
  "username": "danadoe"
}
```

**Error responses**

- `401` missing/invalid/expired token. 
- `403` reading another user's profile as Regular User
- `404` user not found

### 5. Update User / Change Role

| | |
|---|---|
| **Purpose** | Update a profile. Any user edits their own `full_name`, `email`, `department`. **Role change feature:** an Administrator may also assign, update or remove (reset to Regular User) a user's `role` and set `account_status` (Active, Inactive, Suspended). Every role change is audited as `ROLE_CHANGED`. Administrators cannot change their own role or status. |
| **Method / endpoint** | `PUT /TonyAbiHaidar/users/{id}` |
| **Roles** | Administrator (any user, all fields); Regular User (own profile, non-privileged fields) |
| **Path / query parameters** | `id` (path) |

**Request body**

```json
{
  "role": "Auditor"
}
```
Allowed keys: `full_name`, `email`, `department`, `role`, `account_status`.

**Success response**

HTTP 200
```json
{
  "account_status": "Active",
  "created_at": "2026-10-18T18:14:24.678Z",
  "department": "Finance",
  "email": "dana@example.com",
  "full_name": "Dana Doe",
  "id": 11,
  "last_login_at": null,
  "role": "Auditor",
  "username": "danadoe"
}
```

**Error responses**

- `400` unsupported field, invalid role/status, invalid email, or administrator changing own role/status
- `401` missing/invalid/expired token. 
- `403` non-administrator changing role/status, or editing another user
- `404` user not found
- `409` e-mail already exists

### 6. Delete User

| | |
|---|---|
| **Purpose** | Delete an account (its sessions are removed; audit rows are kept with `user_id` set to NULL). |
| **Method / endpoint** | `DELETE /TonyAbiHaidar/users/{id}` |
| **Roles** | Administrator |
| **Path / query parameters** | `id` (path) |

**Request body**

None.

**Success response**

HTTP 200
```json
{
  "message": "User deleted"
}
```

**Error responses**

- `401` missing/invalid/expired token. 
- `403` not an Administrator
- `400` administrator deleting own account
- `404` user not found
- `409` user still referenced by assets/incidents/notes

### 7. Create Asset

| | |
|---|---|
| **Purpose** | Register an IT asset; the owner must exist (verified through the Users service). |
| **Method / endpoint** | `POST /TonyAbiHaidar/assets` |
| **Roles** | Administrator |
| **Path / query parameters** | None |

**Request body**

```json
{
  "name": "DB-Server-02",
  "asset_type": "Database",
  "ip_address": "10.1.1.5",
  "operating_system": "Ubuntu 22.04",
  "department": "IT",
  "owner_id": 2,
  "location": "Beirut",
  "criticality": "High",
  "status": "Active"
}
```
Required: `name`, `asset_type` (Server, Workstation, Database, Application, Network Device, Cloud Resource), `ip_address`, `department`, `owner_id`, `criticality` (Low, Medium, High, Critical). Optional: `operating_system`, `location`, `status` (Active, Inactive, Under Maintenance; default Active).

**Success response**

HTTP 201
```json
{
  "asset_type": "Database",
  "criticality": "High",
  "department": "IT",
  "id": 2,
  "ip_address": "10.1.1.5",
  "location": "Beirut",
  "name": "DB-Server-02",
  "operating_system": "Ubuntu 22.04",
  "owner_id": 2,
  "status": "Active"
}
```

**Error responses**

- `400` missing/invalid field (type, status, criticality, IP address)
- `401` missing/invalid/expired token. 
- `403` not an Administrator
- `404` owner not found

### 8. List Assets

| | |
|---|---|
| **Purpose** | Return all assets. |
| **Method / endpoint** | `GET /TonyAbiHaidar/assets` |
| **Roles** | Administrator, Auditor |
| **Path / query parameters** | None |

**Request body**

None.

**Success response**

HTTP 200
```json
[
  {
    "asset_type": "Server",
    "criticality": "High",
    "department": "IT",
    "id": 1,
    "ip_address": "10.9.9.9",
    "location": "Beirut",
    "name": "Seed-1",
    "operating_system": "Linux",
    "owner_id": 2,
    "status": "Active"
  }
]
```
(truncated to one item)

**Error responses**

- `401` missing/invalid/expired token. 
- `403` role not allowed

### 9. Search Assets

| | |
|---|---|
| **Purpose** | Filter assets (AND-combined, parameterized SQL). |
| **Method / endpoint** | `GET /TonyAbiHaidar/assets/search` |
| **Roles** | Administrator, Security Analyst, Auditor |
| **Path / query parameters** | Query: `name`, `asset_type`, `ip_address`, `department`, `criticality` (all optional) |

**Request body**

None.

**Success response**

HTTP 200
```json
[
  {
    "asset_type": "Database",
    "criticality": "High",
    "department": "IT",
    "id": 2,
    "ip_address": "10.1.1.5",
    "location": "Beirut",
    "name": "DB-Server-02",
    "operating_system": "Ubuntu 22.04",
    "owner_id": 2,
    "status": "Active"
  }
]
```

**Error responses**

- `400` unsupported parameter or invalid value
- `401` missing/invalid/expired token. 
- `403` role not allowed

### 10. Get Asset

| | |
|---|---|
| **Purpose** | Return one asset by id. |
| **Method / endpoint** | `GET /TonyAbiHaidar/assets/{id}` |
| **Roles** | Administrator, Security Analyst, Auditor |
| **Path / query parameters** | `id` (path) |

**Request body**

None.

**Success response**

HTTP 200
```json
{
  "asset_type": "Database",
  "criticality": "High",
  "department": "IT",
  "id": 2,
  "ip_address": "10.1.1.5",
  "location": "Beirut",
  "name": "DB-Server-02",
  "operating_system": "Ubuntu 22.04",
  "owner_id": 2,
  "status": "Active"
}
```

**Error responses**

- `401` missing/invalid/expired token. 
- `403` role not allowed
- `404` asset not found

### 11. Update Asset

| | |
|---|---|
| **Purpose** | Change `name`, `owner_id`, `department`, `criticality` or `status`. |
| **Method / endpoint** | `PUT /TonyAbiHaidar/assets/{id}` |
| **Roles** | Administrator |
| **Path / query parameters** | `id` (path) |

**Request body**

```json
{
  "status": "Under Maintenance",
  "criticality": "Critical"
}
```

**Success response**

HTTP 200
```json
{
  "asset_type": "Database",
  "criticality": "Critical",
  "department": "IT",
  "id": 2,
  "ip_address": "10.1.1.5",
  "location": "Beirut",
  "name": "DB-Server-02",
  "operating_system": "Ubuntu 22.04",
  "owner_id": 2,
  "status": "Under Maintenance"
}
```

**Error responses**

- `400` unsupported field or invalid value
- `401` missing/invalid/expired token. 
- `403` not an Administrator
- `404` asset or new owner not found

### 12. Delete Asset

| | |
|---|---|
| **Purpose** | Delete an asset that no incident references. |
| **Method / endpoint** | `DELETE /TonyAbiHaidar/assets/{id}` |
| **Roles** | Administrator |
| **Path / query parameters** | `id` (path) |

**Request body**

None.

**Success response**

HTTP 200
```json
{
  "message": "Asset deleted"
}
```

**Error responses**

- `401` missing/invalid/expired token. 
- `403` not an Administrator
- `404` asset not found
- `409` asset referenced by incidents

### 13. Create Incident

| | |
|---|---|
| **Purpose** | Report a security incident (status starts as Open). Regular Users may report only as themselves. |
| **Method / endpoint** | `POST /TonyAbiHaidar/incidents` |
| **Roles** | Administrator, Regular User |
| **Path / query parameters** | None |

**Request body**

```json
{
  "title": "Phishing Attack",
  "description": "Employee clicked a suspicious email link",
  "category": "Phishing",
  "severity": "High",
  "reporter_id": 2,
  "asset_id": 1
}
```
Required: `title`, `description`, `category`, `severity` (Low, Medium, High, Critical), `asset_id`; `reporter_id` (defaults to the caller).

**Success response**

HTTP 201
```json
{
  "asset_id": 1,
  "assigned_analyst_id": null,
  "category": "Phishing",
  "created_at": "2026-10-18T18:14:25.249Z",
  "description": "Employee clicked a suspicious email link",
  "id": 10,
  "investigation_notes": [],
  "reporter_id": 2,
  "resolved_at": null,
  "severity": "High",
  "status": "Open",
  "title": "Phishing Attack"
}
```

**Error responses**

- `400` missing/invalid field
- `401` missing/invalid/expired token. 
- `403` role not allowed, or reporting for another user
- `404` reporter or asset not found

### 14. List Incidents

| | |
|---|---|
| **Purpose** | Return all incidents with their notes. |
| **Method / endpoint** | `GET /TonyAbiHaidar/incidents` |
| **Roles** | Administrator, Auditor |
| **Path / query parameters** | None |

**Request body**

None.

**Success response**

HTTP 200
```json
[
  {
    "asset_id": 1,
    "assigned_analyst_id": 3,
    "category": "Phishing",
    "created_at": "2026-10-18T18:09:41.575Z",
    "description": "seeded",
    "id": 1,
    "investigation_notes": [],
    "reporter_id": 2,
    "resolved_at": null,
    "severity": "High",
    "status": "Open",
    "title": "Seed incident"
  }
]
```
(truncated to one item)

**Error responses**

- `401` missing/invalid/expired token. 
- `403` role not allowed

### 15. Get Incident

| | |
|---|---|
| **Purpose** | Return one incident. Regular Users see only incidents they reported; Security Analysts only those assigned to them. |
| **Method / endpoint** | `GET /TonyAbiHaidar/incidents/{id}` |
| **Roles** | Administrator, Auditor, Security Analyst (assigned), Regular User (own) |
| **Path / query parameters** | `id` (path) |

**Request body**

None.

**Success response**

HTTP 200
```json
{
  "asset_id": 1,
  "assigned_analyst_id": null,
  "category": "Phishing",
  "created_at": "2026-10-18T18:14:25.249Z",
  "description": "Employee clicked a suspicious email link",
  "id": 10,
  "investigation_notes": [],
  "reporter_id": 2,
  "resolved_at": null,
  "severity": "High",
  "status": "Open",
  "title": "Phishing Attack"
}
```

**Error responses**

- `401` missing/invalid/expired token. 
- `403` incident not visible to this user
- `404` incident not found

### 16. Assign Incident

| | |
|---|---|
| **Purpose** | Assign an active Security Analyst. |
| **Method / endpoint** | `PUT /TonyAbiHaidar/incidents/{id}/assign` |
| **Roles** | Administrator |
| **Path / query parameters** | `id` (path) |

**Request body**

```json
{
  "analyst_id": 3
}
```

**Success response**

HTTP 200
```json
{
  "asset_id": 1,
  "assigned_analyst_id": 3,
  "category": "Phishing",
  "created_at": "2026-10-18T18:14:25.249Z",
  "description": "Employee clicked a suspicious email link",
  "id": 10,
  "investigation_notes": [],
  "reporter_id": 2,
  "resolved_at": null,
  "severity": "High",
  "status": "Open",
  "title": "Phishing Attack"
}
```

**Error responses**

- `400` `analyst_id` missing/not a positive integer, or user is not an active Security Analyst
- `401` missing/invalid/expired token. 
- `403` not an Administrator
- `404` incident or analyst not found

### 17. Update Incident Status

| | |
|---|---|
| **Purpose** | Advance the lifecycle one step: Open → Under Investigation → Mitigated → Resolved → Closed. Only the assigned analyst (or an Administrator). |
| **Method / endpoint** | `PUT /TonyAbiHaidar/incidents/{id}/status` |
| **Roles** | Administrator, Security Analyst (assigned) |
| **Path / query parameters** | `id` (path) |

**Request body**

```json
{
  "status": "Under Investigation"
}
```

**Success response**

HTTP 200
```json
{
  "asset_id": 1,
  "assigned_analyst_id": 3,
  "category": "Phishing",
  "created_at": "2026-10-18T18:14:25.249Z",
  "description": "Employee clicked a suspicious email link",
  "id": 10,
  "investigation_notes": [],
  "reporter_id": 2,
  "resolved_at": null,
  "severity": "High",
  "status": "Under Investigation",
  "title": "Phishing Attack"
}
```

**Error responses**

- `400` invalid transition (e.g. Open → Closed)
- `401` missing/invalid/expired token. 
- `403` analyst is not the assigned one
- `404` incident not found

### 18. Add Investigation Note

| | |
|---|---|
| **Purpose** | Attach a note to an incident. |
| **Method / endpoint** | `POST /TonyAbiHaidar/incidents/{id}/notes` |
| **Roles** | Administrator, Security Analyst (assigned) |
| **Path / query parameters** | `id` (path) |

**Request body**

```json
{
  "content": "Isolated the device and reset credentials."
}
```

**Success response**

HTTP 201
```json
{
  "analyst_id": 3,
  "content": "Isolated the device and reset credentials.",
  "created_at": "2026-10-18T18:14:25.593Z",
  "id": 4,
  "incident_id": 10
}
```

**Error responses**

- `400` empty `content`
- `401` missing/invalid/expired token. 
- `403` analyst is not the assigned one
- `404` incident not found

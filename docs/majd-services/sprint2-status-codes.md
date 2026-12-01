# HTTP status codes — Services 7, 8, 9 (Majd Aboul Hosn)

Every error response has the same body:

```json
{"status": "error", "message": "<what went wrong>"}
```

A 500 also carries an `error_id` that matches a line in the server log.

| Code | Meaning | When Services 7–9 return it | Example request |
|---|---|---|---|
| 400 | Bad Request | Body is not a JSON object, a required field is missing, an unknown field is sent, or a value is invalid (CVE format, CVSS outside 0–10, unknown severity/status/type, invalid status transition, bad query parameter) | `POST /MajdAboulHosn/vulnerabilities` with `"cvss_score": 11` |
| 401 | Unauthorized | No `Authorization` header, a scheme other than Bearer, an unknown or expired token, an inactive account, or a wrong `X-Service-Token` on internal routes | `GET /MajdAboulHosn/vulnerabilities` with no header |
| 403 | Forbidden | The token is valid but the role may not do this (e.g. Regular User reading vulnerabilities, Auditor creating a playbook, Analyst deleting), or a personal role asks for another user's notifications | `GET /MajdAboulHosn/playbooks` as a Regular User |
| 404 | Not Found | The record id does not exist (or belongs to someone else, for notifications), or the URL is not an endpoint | `GET /MajdAboulHosn/vulnerabilities/987654` |
| 405 | Method Not Allowed | Existing URL, wrong method | `PATCH /MajdAboulHosn/playbooks/1` |
| 500 | Internal Server Error | An unexpected exception. The traceback is logged with an `error_id`; the client sees only the generic message and the id | `GET /MajdAboulHosn/vulnerabilities/_diagnostics/server-error` (only when `MAJD_FAULT_INJECTION=true`, Administrator only) |
| 503 | Service Unavailable | Identity, Assets or the recipient lookup cannot be reached, a service credential is not configured, or the database tables are missing | Any protected request while Identity (port 5000) is stopped |

409 (conflict: concurrent edit, duplicate step number, reused event id), 502
(a dependency answered with invalid data) and 504 (a dependency took longer
than `HTTP_TIMEOUT`) remain as in Sprint 1.

## How unexpected errors stay private

`app/common/majd_errors.py` registers a handler for any exception that is not
an `ApiError` or a Werkzeug HTTP error. It:

1. creates a 12-character `error_id`,
2. writes `Unhandled <ExceptionType> on <METHOD> <path> [error_id=...]` and the
   full traceback to the service log,
3. returns `500 {"status": "error", "message": "Internal server error; the failure was logged for investigation", "error_id": "..."}`.

The exception text, file paths, SQL, and tokens never leave the server. Database
errors are handled separately and return 503 with a fixed message.

The demonstration route raises an exception whose text includes a fake database
path and token. The tests check that neither appears in the response. The
route only exists when `MAJD_FAULT_INJECTION=true` and requires an
Administrator token.

## Tests

`tests/majd/<service>/test_<service>_status_codes.py` — 68 tests in total.

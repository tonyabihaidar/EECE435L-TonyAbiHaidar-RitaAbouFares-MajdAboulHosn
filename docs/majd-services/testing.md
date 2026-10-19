# Services 7-9 testing record

Run from the repository root:

```powershell
python -B -m pytest tests -q -p no:cacheprovider
```

Latest complete regression run: **468 passed in 64.59 seconds**, on 19 October 2026. Tests use temporary
databases; this result is not evidence of manual Postman execution.

Coverage includes authentication, role permissions, validation, persistence, safe migrations,
transaction rollback, Service 7 remediation, Service 8 ownership/read tracking and event delivery,
and Service 9 ordering, assignment, status transitions, retained history and audit integration.
HTTP integration tests exercise identity and cross-service operations, including Service 7/8
regressions. Migration tests verify backups and existing-record preservation.

Manual evidence must come from the running local system. Preserve request/response screenshots,
database views, and captions identifying the student and API operation. Screenshot completion
has not been independently certified. Test results do not establish completion of the final report.

Known limits: business commits and audit/notification enqueue use separate transactions;
a crash between them can lose an event. Cross-service reads do not guarantee a distributed
snapshot. Playbook deletion intentionally retains action history. See the service contracts
for detailed behavior and the root README for other integration issues.

AI assisted repository analysis, implementation, automated tests and documentation for Services
7-9. Student review, understanding and actual manual demonstration remain necessary.

The merge verification includes the current main architecture: separate Assets (5007) and Incidents (5008), name-prefixed Tony routes, linked audit user foreign keys, and incident notifications emitted/retried by the Incidents process. Service 8 integration passed 362 tests before its merge.

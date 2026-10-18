# Majd Aboul Hosn Service 7 implementation walkthrough

See [testing and attribution](testing.md).

1. routes.py declares six name-prefixed endpoints and role decorators; collection routes validate
   filters and use the established pagination envelope.
2. service.py validates inputs, retrieves assets through authenticated HTTP, enforces remediation
   states and timestamp rules, and emits audit events after successful persistence.
3. repository.py owns parameterized vulnerability SQL. Update compares the previously observed
   columns to prevent stale writers from overwriting a concurrent change.
4. models.py converts SQLite rows to an immutable public dataclass. schema.sql defines storage,
   enums, value constraints, indexes, and the asset foreign key.
5. __init__.py builds the standalone application through new_app and exposes additive init-db.
   run_service.py launches it on port 5004. Existing runtime code is reused without modification.
6. Audit requires an allowlist extension in Python and SQL. The explicit migration preserves old
   history. Asset, user, incident, threat and report business logic remains unchanged.

#!/bin/sh
# One-off setup job for the team Compose stack (docker-compose.yml, service "setup").
# Creates every service's tables in the shared database on the /data volume in
# dependency order, then the first administrator. Safe to run again: existing
# tables and records are kept, and an existing administrator is left alone.
set -eu

echo "Initialising shared database at ${IDENTITY_DATABASE}"
flask --app "app:create_app" init-db                          # 1 Users & Identity (users, sessions, MFA)
flask --app "app.services.assets:create_app" init-db          # 2 Assets (needs users)
flask --app "app.services.incidents:create_app" init-db       # 3 Incidents (needs users + assets)
flask --app "app.services.threats:create_app" init-db         # 4 Threat intelligence
flask --app "app.services.audit_logs:create_app" init-db      # 5 Audit logs
flask --app "app.services.vulnerabilities:create_app" init-db # 6 Vulnerabilities (needs assets)
flask --app "app.services.notifications:create_app" init-db   # 7 Notifications
mkdir -p /data/backups
flask --app "app.services.playbooks:create_app" init-db \
      --backup "/data/backups/before-playbooks-$(date +%Y%m%d%H%M%S).db"   # 8 Playbooks (migration backup)
# Reports (service 6) has no tables of its own.

if flask --app "app:create_app" create-admin --username "${ADMIN_USERNAME}" --email "${ADMIN_EMAIL}" \
        --full-name "${ADMIN_FULL_NAME}" --password "${ADMIN_PASSWORD}"; then
    echo "Administrator ${ADMIN_USERNAME} created"
else
    echo "Administrator ${ADMIN_USERNAME} already exists; nothing changed"
fi
echo "Setup complete"

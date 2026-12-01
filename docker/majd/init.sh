#!/bin/sh
# One-off setup job for the Compose stack (Majd Aboul Hosn).
# Creates every table in the shared database on the /data volume, in dependency
# order, and the first administrator. Safe to run again: existing tables and
# records are kept, and an existing administrator is left alone.
set -eu

echo "Initialising shared database at ${IDENTITY_DATABASE}"
flask --app "app:create_app" init-db                           # users, sessions, assets, incidents, notes
flask --app "app.services.assets:create_app" init-db
flask --app "app.services.audit_logs:create_app" init-db
flask --app "app.services.vulnerabilities:create_app" init-db  # Service 7
flask --app "app.services.notifications:create_app" init-db    # Service 8
mkdir -p /data/backups
flask --app "app.services.playbooks:create_app" init-db \
      --backup "/data/backups/before-playbooks-$(date +%Y%m%d%H%M%S).db"   # Service 9

if flask --app "app:create_app" create-admin --username "${ADMIN_USERNAME}" --email "${ADMIN_EMAIL}" \
        --full-name "${ADMIN_FULL_NAME}" --password "${ADMIN_PASSWORD}"; then
    echo "Administrator ${ADMIN_USERNAME} created"
else
    echo "Administrator ${ADMIN_USERNAME} already exists; nothing changed"
fi
echo "Setup complete"

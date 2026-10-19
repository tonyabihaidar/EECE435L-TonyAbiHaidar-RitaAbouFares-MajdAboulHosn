-- Inspection queries for the database screenshots (run after loading schema.sql + sample_data.sql).
-- Run with any SQLite browser, or: python -c "import sqlite3 print(sqlite3.connect('instance/demo.db').execute('SELECT * FROM users').fetchall())"

-- 1. Users and their roles
SELECT id, username, role, account_status FROM users ORDER BY id;

-- 2. Assets with their owners (assets.owner_id -> users.id)
SELECT a.id, a.name, a.asset_type, a.criticality, u.username AS owner
FROM assets a JOIN users u ON u.id = a.owner_id ORDER BY a.id;

-- 3. Incidents with reporter, asset and assigned analyst (three foreign keys)
SELECT i.id, i.title, i.severity, i.status, r.username AS reporter, a.name AS asset, an.username AS analyst
FROM incidents i
JOIN users r ON r.id = i.reporter_id
JOIN assets a ON a.id = i.asset_id
LEFT JOIN users an ON an.id = i.assigned_analyst_id ORDER BY i.id;

-- 4. Investigation notes per incident
SELECT n.id, n.incident_id, u.username AS analyst, n.content FROM investigation_notes n JOIN users u ON u.id = n.analyst_id ORDER BY n.id;

-- 5. Audit log with the acting user (logs.user_id -> users.id, NULL when unknown or deleted)
SELECT l.id, l.timestamp, l.action, l.severity, l.related_service, u.username AS actor
FROM logs l LEFT JOIN users u ON u.id = l.user_id ORDER BY l.id;

-- 6. Role changes recorded by the audit service
SELECT id, timestamp, user_id, description FROM logs WHERE action = 'ROLE_CHANGED';

-- 7. Foreign keys of every table
SELECT m.name AS "table", f."from" AS column, f."table" AS references_table, f."to" AS references_column, f.on_delete
FROM sqlite_master m, pragma_foreign_key_list(m.name) f WHERE m.type = 'table' ORDER BY m.name;

-- 8. Integrity check: must return no rows
PRAGMA foreign_key_check;

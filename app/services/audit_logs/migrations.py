"""Explicit, transactional audit allowlist upgrade for Service 7."""
import re
import sqlite3
from contextlib import closing
from pathlib import Path


def migrate_vulnerabilities(db, backup_path):
    return migrate_services(db, backup_path, {'vulnerabilities'})


def migrate_notifications(db, backup_path):
    return migrate_services(db, backup_path, {'vulnerabilities', 'notifications'})


def migrate_playbooks(db, backup_path):
    return migrate_services(db, backup_path, {'vulnerabilities', 'notifications', 'playbooks'})


def migrate_services(db, backup_path, required):
    """Back up first; preserve rows, schema objects and AUTOINCREMENT high water.

    Refuse unfamiliar schemas rather than silently dropping team extensions.
    Call while application writers are stopped. Never use executescript inside
    this transaction: it can commit pending work before a failing migration.
    """
    row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='logs'").fetchone()
    if row is None:
        raise ValueError('Initialize the audit database first')
    original = row[0]
    pattern = r"(related_service\s+IN\s*\()([^)]*)(\))"
    match = re.search(pattern, original, re.I)
    existing = set(re.findall(r"'([^']+)'", match[2])) if match else set()
    base = {'users','assets','incidents','threats','reports','audit'}
    if not base <= existing or existing - (base | {'vulnerabilities','notifications','playbooks'}):
        raise ValueError('Unrecognized audit allowlist; manual schema review required')
    missing = required - existing
    if not missing:
        return False
    for table in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        name = table[0].replace('"', '""')
        if any(fk[2] == 'logs' for fk in db.execute(f'PRAGMA foreign_key_list("{name}")')):
            raise ValueError('Audit has inbound foreign keys; manual migration review required')
    path = Path(backup_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation prevents overwriting a previous backup.
    with path.open('xb'):
        pass
    with closing(sqlite3.connect(path)) as backup:
        db.backup(backup)
    upgraded = original[:match.start(2)] + match[2] + ''.join(", '"+name+"'" for name in sorted(missing)) + original[match.end(2):]
    upgraded = re.sub(r'CREATE TABLE\s+(?:IF NOT EXISTS\s+)?["`\[]?logs["`\]]?',
                      'CREATE TABLE logs_service7_upgrade', upgraded, count=1, flags=re.I)
    try:
        db.execute('BEGIN IMMEDIATE')
        objects = db.execute("SELECT sql FROM sqlite_master WHERE tbl_name='logs' AND type IN ('index','trigger') AND sql IS NOT NULL").fetchall()
        sequence = db.execute("SELECT seq FROM sqlite_sequence WHERE name='logs'").fetchone()
        db.execute(upgraded)
        db.execute('INSERT INTO logs_service7_upgrade SELECT * FROM logs')
        db.execute('DROP TABLE logs')
        db.execute('ALTER TABLE logs_service7_upgrade RENAME TO logs')
        for obj in objects:
            db.execute(obj[0])
        if sequence:
            db.execute("UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name='logs'", (sequence[0],))
        if db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('Foreign key check failed; migration rolled back')
        db.commit()
    except Exception:
        db.rollback()
        raise
    return True

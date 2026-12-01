"""Real legacy-schema migration, backup, history and rollback checks."""
from pathlib import Path
from contextlib import closing
import sqlite3

import pytest

from app.services.audit_logs.migrations import migrate_vulnerabilities
from app.services.audit_logs.migrations import migrate_notifications
from app.services.audit_logs.migrations import migrate_playbooks


def legacy(tmp_path):
    db = sqlite3.connect(tmp_path/'legacy.db')
    schema = Path('app/services/audit_logs/schema.sql').read_text().replace(", 'vulnerabilities'", '').replace(", 'notifications'", '').replace(", 'playbooks'", '')
    db.executescript(schema)
    db.execute("INSERT INTO logs VALUES(7,NULL,'LOGIN_FAILURE','Original','2026-01-01T00:00:00Z','Warning','users','first')")
    db.execute("INSERT INTO logs VALUES(20,NULL,'LOGIN_FAILURE','Deleted','2026-01-01T00:00:00Z','Warning','users','second')")
    db.execute('DELETE FROM logs WHERE id=20')
    db.commit()
    return db


def test_upgrade_preserves_history_backup_sequence_and_immutability(tmp_path):
    with closing(legacy(tmp_path)) as db:
        before = db.execute('SELECT * FROM logs').fetchall()
        backup_path = tmp_path/'backup.db'
        assert migrate_vulnerabilities(db, backup_path)
        assert db.execute('SELECT * FROM logs').fetchall() == before
        with closing(sqlite3.connect(backup_path)) as backup:
            assert backup.execute('SELECT * FROM logs').fetchall() == before
            assert "'vulnerabilities'" not in backup.execute("SELECT sql FROM sqlite_master WHERE name='logs'").fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE logs SET description='Changed'")
        db.rollback()
        db.execute("INSERT INTO logs(user_id,action,description,timestamp,severity,related_service,event_id) VALUES(NULL,'VULNERABILITY_CREATED','New','2026-01-01T00:00:00Z','Information','vulnerabilities','third')")
        db.commit()
        assert db.execute("SELECT id FROM logs WHERE event_id='third'").fetchone()[0] == 21
        assert not migrate_vulnerabilities(db, tmp_path/'unused.db')
        assert not (tmp_path/'unused.db').exists()
        indexes = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_logs_%'")}
        assert {"idx_logs_user", "idx_logs_timestamp", "idx_logs_action",
                "idx_logs_user_time", "idx_logs_action_time"} <= indexes


def test_migration_refuses_backup_overwrite(tmp_path):
    with closing(legacy(tmp_path)) as db:
        path = tmp_path/'backup.db'
        path.write_bytes(b'keep')
        with pytest.raises(FileExistsError):
            migrate_vulnerabilities(db, path)
        assert path.read_bytes() == b'keep'
        assert db.execute('SELECT description FROM logs').fetchone()[0] == 'Original'


def test_migration_rolls_back_on_schema_conflict(tmp_path):
    with closing(legacy(tmp_path)) as db:
        db.execute('CREATE TABLE logs_service7_upgrade(id INTEGER)')
        db.commit()
        with pytest.raises(sqlite3.OperationalError):
            migrate_vulnerabilities(db, tmp_path/'backup.db')
        assert db.execute('SELECT id,description FROM logs').fetchall() == [(7,'Original')]
        assert db.execute("SELECT name FROM sqlite_master WHERE name='logs_no_update'").fetchone()


def test_service8_upgrade_from_service7_preserves_rows(tmp_path):
    with closing(legacy(tmp_path)) as db:
        # Build the actual Service 7-era CHECK without notifications.
        db.execute('DROP TRIGGER logs_no_update')
        db.execute('DROP TABLE logs')
        db.executescript(Path('app/services/audit_logs/schema.sql').read_text().replace(", 'notifications'",'').replace(", 'playbooks'",''))
        db.execute("INSERT INTO logs VALUES(8,NULL,'VULNERABILITY_CREATED','Preserve','2026-01-01T00:00:00Z','Information','vulnerabilities','s7')")
        db.commit()
        assert migrate_notifications(db,tmp_path/'s8-backup.db')
        assert db.execute('SELECT id,description FROM logs').fetchall()==[(8,'Preserve')]
        db.execute("INSERT INTO logs VALUES(9,NULL,'NOTIFICATION_CREATED','New','2026-01-01T00:00:00Z','Information','notifications','s8')")
        db.commit()
        assert not migrate_notifications(db,tmp_path/'unused-s8.db')
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE logs SET description='Forbidden'")
        db.rollback()


def test_service9_migration_preserves_service8_schema_and_rows(tmp_path):
    with closing(sqlite3.connect(tmp_path/'service8.db')) as db:
        db.executescript(Path('app/services/audit_logs/schema.sql').read_text().replace(", 'playbooks'",''))
        db.execute("INSERT INTO logs VALUES(30,NULL,'NOTIFICATION_CREATED','Keep','2026-01-01T00:00:00Z','Information','notifications','original')")
        db.commit()
        assert migrate_playbooks(db,tmp_path/'service9-backup.db')
        assert db.execute('SELECT id,description FROM logs').fetchall()==[(30,'Keep')]
        db.execute("INSERT INTO logs(user_id,action,description,timestamp,severity,related_service,event_id) VALUES(NULL,'PLAYBOOK_CREATED','New','2026-01-01T00:00:00Z','Information','playbooks','new')")
        db.commit()
        assert db.execute("SELECT id FROM logs WHERE event_id='new'").fetchone()[0]==31
        assert not migrate_playbooks(db,tmp_path/'unused.db')
        # Earlier migration commands remain safe on the upgraded schema.
        assert not migrate_vulnerabilities(db,tmp_path/'unused7.db')
        assert not migrate_notifications(db,tmp_path/'unused8.db')
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE logs SET description='Forbidden'")
        db.rollback()

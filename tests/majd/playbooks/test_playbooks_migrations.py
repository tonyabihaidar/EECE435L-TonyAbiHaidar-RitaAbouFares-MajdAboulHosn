"""Backups precede additive schema changes; no existing data is replaced."""
from pathlib import Path
import sqlite3
import pytest

from majd_testing import SCHEMA

from app.services.playbooks.migrations import initialize


def database(tmp_path):
    db=sqlite3.connect(tmp_path/'shared.db')
    db.execute('PRAGMA foreign_keys=ON')
    db.executescript(SCHEMA.read_text())
    db.execute("INSERT INTO users(full_name,username,email,password_hash,department,role) VALUES('Keep','keep','keep@example.test','unchanged','Lab','Administrator')")
    db.commit()
    return db


def test_additive_initialization_and_backup_preserve_records(tmp_path):
    db=database(tmp_path)
    try:
        before=db.execute('SELECT * FROM users').fetchall()
        assert initialize(db,tmp_path/'before.db')
        assert db.execute('SELECT * FROM users').fetchall()==before
        with sqlite3.connect(tmp_path/'before.db') as backup:
            assert backup.execute('SELECT * FROM users').fetchall()==before
            assert not backup.execute("SELECT name FROM sqlite_master WHERE name='playbooks'").fetchone()
        assert not initialize(db,tmp_path/'unused.db')
        assert not (tmp_path/'unused.db').exists()
        assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
    finally:
        db.close()


def test_backup_collision_cannot_modify_database(tmp_path):
    db=database(tmp_path)
    try:
        backup=tmp_path/'keep.db';backup.write_bytes(b'keep')
        with pytest.raises(FileExistsError):
            initialize(db,backup)
        assert backup.read_bytes()==b'keep'
        assert not db.execute("SELECT name FROM sqlite_master WHERE name='playbooks'").fetchone()
    finally:
        db.close()


def test_incompatible_existing_schema_is_rejected(tmp_path):
    db=database(tmp_path)
    try:
        db.execute('CREATE TABLE playbooks(id INTEGER, valuable TEXT)')
        db.execute("INSERT INTO playbooks VALUES(1,'keep')");db.commit()
        with pytest.raises(ValueError,match='Incompatible'):
            initialize(db,tmp_path/'before.db')
        assert db.execute('SELECT * FROM playbooks').fetchall()==[(1,'keep')]
        assert not db.execute("SELECT name FROM sqlite_master WHERE name='response_actions'").fetchone()
    finally:
        db.close()


def test_foreign_key_failure_rolls_back_all_new_objects(tmp_path):
    db=database(tmp_path)
    try:
        db.execute('PRAGMA foreign_keys=OFF')
        db.execute("INSERT INTO assets(name,asset_type,ip_address,department,owner_id,criticality) VALUES('Orphan','Server','192.0.2.1','Lab',999,'High')")
        db.commit();db.execute('PRAGMA foreign_keys=ON')
        with pytest.raises(ValueError,match='Foreign key'):
            initialize(db,tmp_path/'before.db')
        assert not db.execute("SELECT name FROM sqlite_master WHERE name='playbooks'").fetchone()
        assert db.execute('SELECT COUNT(*) FROM assets').fetchone()[0]==1
    finally:
        db.close()

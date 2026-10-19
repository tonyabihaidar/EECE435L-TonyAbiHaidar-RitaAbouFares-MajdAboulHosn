"""Backup-first, additive initialization; reject incompatible preexisting objects."""
from pathlib import Path
import re
import sqlite3


def normalize(sql):
    return re.sub(r'\s+', '', sql.replace('IF NOT EXISTS', '')).rstrip(';').lower()


def initialize(db, backup_path):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone():
        raise ValueError('Initialize identity in this shared database first; users table required')
    schema = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
    with sqlite3.connect(':memory:') as reference:
        reference.executescript(schema)
        expected = reference.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name!='sqlite_sequence'").fetchall()
    missing = []
    for name,sql in expected:
        current = db.execute('SELECT sql FROM sqlite_master WHERE name=?', (name,)).fetchone()
        if current is None:
            missing.append(sql)
        elif normalize(current[0]) != normalize(sql):
            raise ValueError(f'Incompatible existing Service 9 schema object: {name}; manual review required')
    if not missing:
        return False
    path = Path(backup_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb'):
        pass
    backup = sqlite3.connect(path)
    try:
        db.backup(backup)
    finally:
        backup.close()
    try:
        db.execute('BEGIN IMMEDIATE')
        for sql in missing:
            db.execute(sql)
        if db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('Foreign key check failed; initialization rolled back')
        db.commit()
    except Exception:
        db.rollback()
        raise
    return True

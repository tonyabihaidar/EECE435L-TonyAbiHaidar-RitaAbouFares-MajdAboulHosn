"""Parameterized queries restricted to the vulnerability-owned table."""
from app.common.majd_paging import where_clause
from app.database.connection import get_db


class VulnerabilityRepository:
    FIELDS = ('title', 'description', 'cve_id', 'cvss_score', 'severity', 'asset_id',
              'discovery_source', 'status', 'created_at', 'resolved_at')
    UPDATABLE = {'description', 'severity', 'cvss_score', 'status', 'resolved_at'}
    FILTERS = {'cve_id', 'severity', 'asset_id', 'status'}

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get(self, record_id):
        return self.db.execute('SELECT * FROM vulnerabilities WHERE id=?', (record_id,)).fetchone()

    def create(self, record):
        with self.db:
            cursor = self.db.execute(
                'INSERT INTO vulnerabilities (' + ','.join(self.FIELDS) + ') VALUES (' +
                ','.join('?' for _ in self.FIELDS) + ')', tuple(record[key] for key in self.FIELDS))
        return self.get(cursor.lastrowid)

    def list_all(self, filters):
        if set(filters) - self.FILTERS:
            raise ValueError('Unsupported filter')
        where = ' AND '.join(key + '=?' for key in filters) or '1=1'
        return self.db.execute('SELECT * FROM vulnerabilities WHERE ' + where +
                               ' ORDER BY created_at DESC,id DESC', tuple(filters.values())).fetchall()

    def page(self, filters, limit, offset):
        """One page plus the total match count, both computed by SQLite (Sprint 2 optimization)."""
        if set(filters) - self.FILTERS:
            raise ValueError('Unsupported filter')
        where, args = where_clause(filters)
        total = self.db.execute('SELECT COUNT(*) FROM vulnerabilities WHERE ' + where, args).fetchone()[0]
        rows = self.db.execute('SELECT * FROM vulnerabilities WHERE ' + where +
                               ' ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?', (*args, limit, offset)).fetchall()
        return rows, total

    def update(self, record_id, changes, previous):
        """Compare the complete prior record to prevent lost concurrent updates."""
        if not changes or set(changes) - self.UPDATABLE:
            raise ValueError('Unsupported update')
        setters = ','.join(key + '=?' for key in changes)
        predicate = ' AND '.join(key + ' IS ?' for key in self.FIELDS)
        with self.db:
            cursor = self.db.execute('UPDATE vulnerabilities SET ' + setters +
                ' WHERE id=? AND ' + predicate,
                (*changes.values(), record_id, *(previous[key] for key in self.FIELDS)))
        return self.get(record_id) if cursor.rowcount else None

    def delete(self, record_id):
        with self.db:
            cursor = self.db.execute('DELETE FROM vulnerabilities WHERE id=?', (record_id,))
        return cursor.rowcount > 0

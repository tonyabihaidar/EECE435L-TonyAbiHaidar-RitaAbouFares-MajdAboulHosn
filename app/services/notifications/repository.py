"""Notification-owned SQL, atomic read tracking and event idempotency."""
from app.common.majd_paging import where_clause
from app.database.connection import get_db


class NotificationRepository:
    FIELDS = ('user_id','title','message','notification_type','severity','status','created_at','read_at','event_id')
    FILTERS = {'user_id','notification_type','severity','status'}

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get(self, record_id, owner=None):
        sql = 'SELECT * FROM notifications WHERE id=?'
        args = [record_id]
        if owner is not None:
            sql += ' AND user_id=?'
            args.append(owner)
        return self.db.execute(sql, args).fetchone()

    def insert(self, record):
        cursor = self.db.execute('INSERT INTO notifications ('+','.join(self.FIELDS)+') VALUES ('+
            ','.join('?' for _ in self.FIELDS)+')', tuple(record[key] for key in self.FIELDS))
        return self.get(cursor.lastrowid)

    def create(self, record):
        with self.db:
            return self.insert(record)

    def list_all(self, filters):
        if set(filters) - self.FILTERS:
            raise ValueError('Unsupported notification filter')
        where = ' AND '.join(key+'=?' for key in filters) or '1=1'
        return self.db.execute('SELECT * FROM notifications WHERE '+where+
            ' ORDER BY created_at DESC,id DESC', tuple(filters.values())).fetchall()

    def page(self, filters, limit, offset):
        """One page plus the total match count, both computed by SQLite (Sprint 2 optimization)."""
        if set(filters) - self.FILTERS:
            raise ValueError('Unsupported notification filter')
        where, args = where_clause(filters)
        total = self.db.execute('SELECT COUNT(*) FROM notifications WHERE '+where, args).fetchone()[0]
        rows = self.db.execute('SELECT * FROM notifications WHERE '+where+
            ' ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?', (*args, limit, offset)).fetchall()
        return rows, total

    def mark_read(self, record_id, stamp, owner=None):
        sql = "UPDATE notifications SET status='Read',read_at=? WHERE id=? AND status='Unread'"
        args = [stamp,record_id]
        if owner is not None:
            sql += ' AND user_id=?'
            args.append(owner)
        with self.db:
            changed = self.db.execute(sql,args).rowcount > 0
        return self.get(record_id,owner), changed

    def delete(self, record_id):
        with self.db:
            return self.db.execute('DELETE FROM notifications WHERE id=?',(record_id,)).rowcount > 0

    def receipt(self, event_id):
        return self.db.execute('SELECT * FROM notification_events WHERE event_id=?',(event_id,)).fetchone()

    def ingest(self, event_id, payload, records, stamp):
        with self.db:
            created = self.db.execute('INSERT INTO notification_events VALUES(?,?,?,?) ON CONFLICT(event_id) DO NOTHING',
                (event_id,payload,len(records),stamp)).rowcount > 0
            if created:
                for record in records:
                    self.insert(record)
            receipt = self.receipt(event_id)
        return receipt, created

"""Owned SQL with atomic history recording and concurrent-change protection."""
from app.common.errors import ApiError
from app.database.connection import get_db


class PlaybookRepository:
    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get(self, record_id):
        return self.db.execute('SELECT * FROM playbooks WHERE id=? AND deleted_at IS NULL',(record_id,)).fetchone()

    def list_all(self):
        return self.db.execute('SELECT * FROM playbooks WHERE deleted_at IS NULL ORDER BY created_at DESC,id DESC').fetchall()

    def list_with_action_counts(self):
        """Active playbooks with the number of response actions each defines (Sprint 2 recommendations)."""
        return self.db.execute('SELECT p.*, COUNT(a.id) AS action_count FROM playbooks p '
            'LEFT JOIN response_actions a ON a.playbook_id=p.id WHERE p.deleted_at IS NULL '
            'GROUP BY p.id ORDER BY p.id').fetchall()

    def create(self, record):
        fields = ('name','description','incident_category','severity','created_by','created_at')
        with self.db:
            cursor = self.db.execute('INSERT INTO playbooks ('+','.join(fields)+') VALUES (?,?,?,?,?,?)',
                                     tuple(record[key] for key in fields))
        return self.get(cursor.lastrowid)

    def actions(self, playbook_id):
        return self.db.execute('SELECT * FROM response_actions WHERE playbook_id=? ORDER BY step_number,id',(playbook_id,)).fetchall()

    def action(self, action_id):
        return self.db.execute('SELECT a.* FROM response_actions a JOIN playbooks p ON p.id=a.playbook_id '
            'WHERE a.id=? AND p.deleted_at IS NULL',(action_id,)).fetchone()

    def history(self, action_id):
        return self.db.execute('SELECT * FROM response_action_history WHERE action_id=? ORDER BY id',(action_id,)).fetchall()

    def histories(self, playbook_id):
        """History of every action in a playbook in one query, grouped by action (Sprint 2 optimization)."""
        grouped = {}
        for row in self.db.execute('SELECT h.* FROM response_action_history h '
                'JOIN response_actions a ON a.id=h.action_id WHERE a.playbook_id=? ORDER BY h.action_id,h.id',
                (playbook_id,)):
            grouped.setdefault(row['action_id'], []).append(dict(row))
        return grouped

    def record_history(self, row, actor, stamp):
        self.db.execute('INSERT INTO response_action_history '
            '(action_id,status,assigned_user_id,completed_at,changed_by,changed_at) VALUES(?,?,?,?,?,?)',
            (row['id'],row['status'],row['assigned_user_id'],row['completed_at'],actor,stamp))

    def add_action(self, playbook_id, record, actor):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            if self.get(playbook_id) is None:
                raise ApiError(404,'Playbook not found')
            cursor = self.db.execute('INSERT INTO response_actions '
                '(playbook_id,action_description,step_number,assigned_user_id,created_at) VALUES(?,?,?,?,?)',
                (playbook_id,record['action_description'],record['step_number'],record['assigned_user_id'],record['created_at']))
            row = self.action(cursor.lastrowid)
            self.record_history(row,actor,record['created_at'])
        return row

    def update_action(self, action_id, clean, previous, actor, stamp):
        if not clean or set(clean) - {'status','assigned_user_id','completed_at'}:
            raise ValueError('Unsupported action update')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            current = self.action(action_id)
            if current is None:
                raise ApiError(404,'Response action not found')
            if current['revision'] != previous['revision']:
                raise ApiError(409,'Action changed concurrently; retrieve the playbook and retry')
            self.db.execute('UPDATE response_actions SET '+','.join(key+'=?' for key in clean)+
                ',revision=revision+1 WHERE id=?',(*clean.values(),action_id))
            row = self.action(action_id)
            self.record_history(row,actor,stamp)
        return row

    def delete(self, playbook_id, stamp):
        with self.db:
            return self.db.execute('UPDATE playbooks SET deleted_at=? WHERE id=? AND deleted_at IS NULL',
                (stamp,playbook_id)).rowcount > 0

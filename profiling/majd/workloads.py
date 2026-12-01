"""Repeatable profiling workloads for Services 7, 8 and 9 (Majd Aboul Hosn, Sprint 2).

Each workload builds the real service app on a temporary SQLite database seeded
with a fixed, deterministic data set, starts a local HTTP server standing in for
Identity (so every request validates its token over real HTTP, as in
production), and replays a fixed list of API requests through Flask's test
client. Nothing touches instance/security.db.

    Service 7  20,000 vulnerabilities; 40 x list (page_size=100), 40 x search severity=Critical
    Service 8  20,000 notifications for one analyst + 5,000 for others;
               40 x GET /notifications/user/2, 40 x search status=Unread (as that analyst)
    Service 9  one playbook with 300 actions, 3 history rows each; 30 x GET /playbooks/1
"""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flask import Flask, jsonify, request  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402
import logging  # noqa: E402

logging.getLogger("werkzeug").setLevel(logging.WARNING)  # keep the stub server quiet

ROLES = {'admin': ('Administrator', 1), 'analyst': ('Security Analyst', 2),
         'auditor': ('Auditor', 3), 'regular': ('Regular User', 4)}
SEVERITIES = ['Low', 'Medium', 'High', 'Critical']


@contextmanager
def identity_server():
    """Local Identity stand-in: GET /RitaAbouFares/identity validates the bearer token."""
    app = Flask('identity_stub')

    @app.get('/RitaAbouFares/identity')
    def whoami():
        token = request.headers.get('Authorization', '').partition(' ')[2]
        if token not in ROLES:
            return jsonify(status='error', message='Invalid or expired token'), 401
        role, user_id = ROLES[token]
        return jsonify(id=user_id, role=role, account_status='Active')

    server = make_server('127.0.0.1', 0, app, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}/RitaAbouFares/identity'
    finally:
        server.shutdown()
        thread.join(timeout=5)


def seed_shared(db):
    db.executescript((ROOT / 'app' / 'database' / 'schema.sql').read_text(encoding='utf-8'))
    for role, user_id in ROLES.values():
        name = role.lower().replace(' ', '_')
        db.execute('INSERT INTO users(id,full_name,username,email,password_hash,department,role) VALUES(?,?,?,?,?,?,?)',
                   (user_id, role, name, name + '@example.test', 'unused', 'Lab', role))
    db.execute("INSERT INTO assets(name,asset_type,ip_address,department,owner_id,criticality) "
               "VALUES('Lab server','Server','192.0.2.10','Lab',1,'High')")
    db.commit()


def stamp(i):
    return f'2026-{1 + i // 40000 % 12:02d}-{1 + i // 1440 % 28:02d}T{i // 60 % 24:02d}:{i % 60:02d}:00.000000Z'


def build(service, folder, identity_url):
    """Create the app for ``service`` on a seeded database in ``folder``; return (app, requests)."""
    database = str(Path(folder) / f'{service}.db')
    config = {'TESTING': True, 'DATABASE': database, 'AUDIT_ENABLED': False, 'IDENTITY_URL': identity_url,
              'NOTIFICATION_IDENTITY_TOKEN': 'unused', 'HTTP_TIMEOUT': 5}
    with sqlite3.connect(database) as db:
        seed_shared(db)
    db = sqlite3.connect(database)
    try:
        if service == 'vulnerabilities':
            from app.services.vulnerabilities import create_app
            app = create_app(config)
            assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
            db.executemany('INSERT INTO vulnerabilities(title,description,cve_id,cvss_score,severity,asset_id,'
                           'discovery_source,status,created_at,resolved_at) VALUES(?,?,?,?,?,?,?,?,?,NULL)',
                           [(f'Finding {i}', f'Profiling record {i}', f'CVE-2024-{i:05d}', round(i % 101 / 10, 1),
                             SEVERITIES[i % 4], 1, 'Profiling seed', 'Open', stamp(i)) for i in range(20000)])
            base = '/MajdAboulHosn/vulnerabilities'
            requests = [('analyst', base + '?page_size=100')] * 40 + [('analyst', base + '/search?severity=Critical&page_size=100')] * 40
        elif service == 'notifications':
            from app.services.notifications import create_app
            app = create_app(config)
            assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
            rows = [(2 if i < 20000 else 1 + i % 4, f'Alert {i}', f'Profiling notification {i}', 'Security Alert',
                     SEVERITIES[i % 4], 'Unread', stamp(i)) for i in range(25000)]
            db.executemany('INSERT INTO notifications(user_id,title,message,notification_type,severity,status,created_at) '
                           'VALUES(?,?,?,?,?,?,?)', rows)
            base = '/MajdAboulHosn/notifications'
            requests = [('analyst', base + '/user/2?page_size=100')] * 40 + [('analyst', base + '/search?status=Unread&page_size=100')] * 40
        elif service == 'playbooks':
            from app.services.playbooks import create_app
            app = create_app(config)
            backup = str(Path(folder) / 'backup.db')
            assert app.test_cli_runner().invoke(args=['init-db', '--backup', backup]).exit_code == 0
            db.execute("INSERT INTO playbooks(id,name,description,incident_category,severity,created_by,created_at) "
                       "VALUES(1,'Ransomware','Profiling playbook','Malware','Critical',1,?)", (stamp(0),))
            db.executemany('INSERT INTO response_actions(id,playbook_id,action_description,step_number,created_at) '
                           'VALUES(?,1,?,?,?)', [(i, f'Step {i}', i, stamp(i)) for i in range(1, 301)])
            db.executemany('INSERT INTO response_action_history(action_id,status,assigned_user_id,completed_at,changed_by,changed_at) '
                           "VALUES(?,'Pending',NULL,NULL,1,?)", [(i, stamp(i + k)) for i in range(1, 301) for k in range(3)])
            requests = [('analyst', '/MajdAboulHosn/playbooks/1')] * 30
        else:
            raise ValueError(service)
        db.commit()
    finally:
        db.close()
    return app, requests


def replay(app, requests):
    """Send every request; fail loudly if any is not 200 so a broken run is never measured."""
    client = app.test_client()
    sizes = 0
    for token, path in requests:
        response = client.get(path, headers={'Authorization': 'Bearer ' + token})
        if response.status_code != 200:
            raise RuntimeError(f'{path} -> {response.status_code} {response.get_data(as_text=True)[:200]}')
        sizes += len(response.get_data())
    return sizes


@contextmanager
def prepared(service):
    """Yield (app, requests) for a fresh seeded copy of the service; cleaned up afterwards."""
    with tempfile.TemporaryDirectory(prefix=f'majd-profile-{service}-') as folder, identity_server() as url:
        app, requests = build(service, folder, url)
        yield app, requests


SERVICES = ('vulnerabilities', 'notifications', 'playbooks')
OUTPUT = ROOT / 'profiling' / 'majd' / 'results'
os.makedirs(OUTPUT, exist_ok=True)

"""Shared constants and helpers for Majd Aboul Hosn's Service 7-9 test suites.

Paths are resolved from this file, so the suites run the same from the
repository root or from a service directory (as the service Makefiles do).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / 'app' / 'database' / 'schema.sql'

ROLE_TOKENS = {'admin': 'Administrator', 'analyst': 'Security Analyst',
               'auditor': 'Auditor', 'regular': 'Regular User'}
ROLE_IDS = {'Administrator': 1, 'Security Analyst': 2, 'Auditor': 3, 'Regular User': 4}
# Port 9 (discard) is closed on a normal machine, so connections are refused at once.
UNREACHABLE_IDENTITY = 'http://127.0.0.1:9/RitaAbouFares/identity'
SECRET_FRAGMENTS = ('security.db', 'demo-secret-value', 'RuntimeError', 'Traceback', 'C:/')


def fake_identity(token):
    """Resolve the test tokens 'admin', 'analyst', 'auditor', 'regular' to identities."""
    role = ROLE_TOKENS.get(token)
    return {'id': ROLE_IDS[role], 'role': role, 'account_status': 'Active'} if role else None


def auth(role='admin'):
    return {'Authorization': 'Bearer ' + role}


def seed_identity_tables(db):
    """Create the shared schema with one user per role and one asset."""
    db.executescript(SCHEMA.read_text(encoding='utf-8'))
    for role, user_id in ROLE_IDS.items():
        name = role.lower().replace(' ', '_')
        db.execute('INSERT INTO users(id,full_name,username,email,password_hash,department,role) '
                   'VALUES(?,?,?,?,?,?,?)', (user_id, role, name, name + '@example.test', 'unused', 'Lab', role))
    db.execute("INSERT INTO assets(name,asset_type,ip_address,department,owner_id,criticality) "
               "VALUES('Lab server','Server','192.0.2.10','Lab',1,'High')")
    db.commit()


def assert_error_body(response, status):
    """Every error has the same shape and never exposes internals."""
    assert response.status_code == status, response.get_data(as_text=True)
    body = response.get_json()
    assert body['status'] == 'error' and isinstance(body['message'], str) and body['message']
    text = response.get_data(as_text=True)
    assert not any(fragment in text for fragment in SECRET_FRAGMENTS), text
    return body

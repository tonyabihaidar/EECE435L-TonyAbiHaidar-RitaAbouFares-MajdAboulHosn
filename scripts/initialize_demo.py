"""Initialize an explicitly selected disposable demonstration database.

Operator must set DEMO_DATA=true. No existing users/data are overwritten.
This script is not part of a production container entrypoint.
"""
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from importlib import import_module
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from werkzeug.security import generate_password_hash


def main():
    if os.environ.get("DEMO_DATA") != "true":
        raise SystemExit("DEMO_DATA=true is required")
    database = os.environ["IDENTITY_DATABASE"]
    password = os.environ["DEMO_PASSWORD"]
    for module in ["app", "app.services.assets", "app.services.incidents", "app.services.threats",
                   "app.services.audit_logs", "app.services.vulnerabilities"]:
        app = import_module(module).create_app({"DATABASE": database, "AUDIT_ENABLED": False})
        result = app.test_cli_runner().invoke(args=["init-db"])
        if result.exit_code:
            raise RuntimeError(result.output) from result.exception
        print(result.output.strip(), flush=True)
    db = sqlite3.connect(database)
    if db.execute("SELECT count(*) FROM users").fetchone()[0]:
        print("Existing database retained; demonstration seed skipped")
        db.close()
        return
    for name, role in [("admin", "Administrator"), ("auditor", "Auditor"),
                       ("analyst", "Security Analyst"), ("regular", "Regular User")]:
        db.execute("INSERT INTO users(full_name,username,email,password_hash,department,role,account_status) VALUES(?,?,?,?,?,?,?)",
                   ("Rita demonstration " + name, "rita-demo-" + name, name + "@rita-demo.example",
                    generate_password_hash(password), "Security Lab", role, "Active"))
    db.execute("INSERT INTO assets(name,asset_type,ip_address,operating_system,department,owner_id,location,criticality,status) VALUES(?,?,?,?,?,?,?,?,?)",
               ("Lab server", "Server", "192.0.2.10", "Linux", "Security Lab", 1, "Local demo", "Critical", "Active"))
    now = datetime.now(timezone.utc)
    for i, severity in enumerate(["Critical", "High", "Medium"]):
        created = now - timedelta(days=i, hours=2)
        resolved = created + timedelta(hours=1) if i == 1 else None
        db.execute("INSERT INTO incidents(title,description,category,severity,reporter_id,asset_id,status,created_at,resolved_at) VALUES(?,?,?,?,?,?,?,?,?)",
                   ("Demonstration incident " + str(i + 1), "Controlled analytics input", "Malware", severity, 1, 1,
                    "Resolved" if resolved else "Open", created.isoformat(), resolved.isoformat() if resolved else None))
    db.execute("INSERT INTO vulnerabilities(title,description,cve_id,cvss_score,severity,asset_id,discovery_source,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
               ("Demonstration exposure", "Controlled analytics input", "CVE-2026-12345", 9.5, "Critical", 1, "Local fixture", "Open", now.isoformat()))
    db.commit()
    assert not db.execute("PRAGMA foreign_key_check").fetchall()
    print("Seed complete: 4 users, 1 asset, 3 incidents, 1 vulnerability; foreign_key_check OK")
    db.close()


if __name__ == "__main__":
    main()

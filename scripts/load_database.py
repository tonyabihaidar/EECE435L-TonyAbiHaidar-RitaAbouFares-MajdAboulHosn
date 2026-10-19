"""Create a SQLite database from database/schema.sql (and optionally database/sample_data.sql).

    python scripts/load_database.py --db instance/demo.db --sample
Refuses to overwrite an existing file unless --force is given. Prints row counts and runs PRAGMA foreign_key_check.
"""
import argparse
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLES = ["users", "sessions", "assets", "incidents", "investigation_notes", "threats", "logs", "vulnerabilities",
          "notification_events", "notifications", "playbooks", "response_actions", "response_action_history"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="database file to create")
    parser.add_argument("--sample", action="store_true", help="also load database/sample_data.sql")
    parser.add_argument("--force", action="store_true", help="replace an existing file")
    args = parser.parse_args()
    path = Path(args.db)
    if path.exists():
        if not args.force:
            raise SystemExit(f"{path} already exists; pass --force to replace it")
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript((ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))
    if args.sample:
        db.executescript((ROOT / "database" / "sample_data.sql").read_text(encoding="utf-8"))
        db.commit()
    violations = db.execute("PRAGMA foreign_key_check").fetchall()
    for table in TABLES:
        print(f"{table:20} {db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0]} rows")
    print("foreign_key_check:", "OK" if not violations else violations)
    db.close()


if __name__ == "__main__":
    main()

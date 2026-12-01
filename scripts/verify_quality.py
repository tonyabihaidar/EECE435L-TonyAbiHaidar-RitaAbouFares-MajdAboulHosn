"""Record real local lint and security-scan exit status for report evidence."""
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ["app/common", "app/services/threats", "app/services/audit_logs", "app/services/reports"]


def main():
    records = []
    commands = [
        [sys.executable, "-m", "flake8", *TARGETS, "--select=F631,F7,F82", "--show-source"],
        [sys.executable, "-m", "bandit", "-r", *TARGETS, "-x", ".pybuilder,target", "-ll", "-f", "json", "-o", "evidence/raw/bandit.json"],
    ]
    for command in commands:
        result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
        records.append(dict(command=subprocess.list2cmdline(command), exit_code=result.returncode,
                            stdout=result.stdout, stderr=result.stderr, executed_at=datetime.now(timezone.utc).isoformat()))
    (ROOT / "evidence/raw/local-quality.json").write_text(json.dumps(records, indent=2), encoding="utf8")
    print(json.dumps(records, indent=2))
    if any(record["exit_code"] for record in records):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

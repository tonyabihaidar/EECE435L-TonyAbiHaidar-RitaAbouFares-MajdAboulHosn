"""Lab 9: repeatable real-service workloads on disposable data, before and after.

Run from project root: python scripts/profile_services.py --phase before
No production database or network connection is used. The report client is an
explicit fixture transport so measurements isolate validation and aggregation.
"""
import argparse
import cProfile
import io
import json
import platform
import pstats
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from line_profiler import LineProfiler
from memory_profiler import memory_usage

from app.services.threats import create_app as threats_app
from app.services.audit_logs import create_app as audit_app
from app.services.reports import create_app as reports_app
from app.services.reports.service import ReportsService
from app.common.service_runtime import utcnow


def run(service, phase, rows, repeats, output):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rita-profile-") as temp:
        stamp = utcnow()
        config = {"TESTING": True, "DATABASE": str(Path(temp) / "workload.db"),
                  "AUDIT_ENABLED": False, "NOTIFICATIONS_ENABLED": False,
                  "IDENTITY_RESOLVER": lambda token: {"id": 1, "role": "Administrator"}}
        factory = {"threats": threats_app, "audit": audit_app, "reports": reports_app}[service]
        app = factory(config)
        if service != "reports":
            initialized = app.test_cli_runner().invoke(args=["init-db"])
            assert initialized.exit_code == 0, initialized.output
            with sqlite3.connect(config["DATABASE"]) as db:
                if service == "threats":
                    db.executemany("INSERT INTO threats(threat_type,threat_value,description,severity,source,date_added) VALUES(?,?,?,?,?,?)",
                                   [("Domain", f"i{i}.example", "Profile workload", "High", "Local workload", stamp) for i in range(rows)])
                else:
                    db.executemany("INSERT INTO logs(user_id,action,description,timestamp,severity,related_service,event_id) VALUES(?,?,?,?,?,?,?)",
                                   [(1, "PROFILE_READ", "Profile workload", stamp, "Information", "threats", f"profile-{i}") for i in range(rows)])
            db.close()
            client = app.test_client()
            path = "/RitaAbouFares/" + ("threats" if service == "threats" else "logs")

            def workload():
                response = client.get(path + "?page=1&page_size=100", headers={"Authorization": "Bearer profile"})
                assert response.status_code == 200, response.text
                data = response.json
                assert len(data["items"]) == 100 and data["pagination"]["total"] == rows
                return [r["id"] for r in data["items"]]

            from app.services.threats.service import ThreatService
            from app.services.threats.repository import ThreatRepository
            from app.services.audit_logs.service import AuditLogService
            from app.services.audit_logs.repository import AuditLogRepository
            methods = ([ThreatService.list_threats, ThreatRepository.list_all] if service == "threats"
                       else [AuditLogService.all, AuditLogService.as_dict, AuditLogRepository.list_all])
            # Add new bounded-read functions after optimization using the same profiler.
            owner = ThreatService if service == "threats" else AuditLogService
            if hasattr(owner, "page"):
                methods.append(owner.page)
        else:
            records = [{"id": i + 1, "severity": "High", "threat_type": "Domain", "date_added": stamp} for i in range(rows)]

            class WorkloadClient:
                def collection(self, name):
                    assert name == "threats"
                    return records

            def workload():
                with app.app_context():
                    data = ReportsService(WorkloadClient()).threats()
                assert data["total_threats"] == rows and len(data["recent_threats"]) == rows
                return [r["id"] for r in data["recent_threats"]]

            methods = [ReportsService._collect, ReportsService._timestamp, ReportsService._recent, ReportsService.threats]
        expected = workload()  # warm-up, same correctness assertion both phases
        durations = []
        for _ in range(repeats):
            start = time.perf_counter()
            assert workload() == expected
            durations.append(time.perf_counter() - start)
        profiler = cProfile.Profile()
        profiler.runcall(workload)
        profiler.dump_stats(str(output / f"{service}-{phase}.prof"))
        stream = io.StringIO()
        pstats.Stats(profiler, stream=stream).sort_stats("cumulative").print_stats(22)
        (output / f"{service}-{phase}-cpu.txt").write_text(stream.getvalue(), encoding="utf8")
        line = LineProfiler(*methods)
        line.runcall(workload)
        stream = io.StringIO()
        line.print_stats(stream=stream)
        (output / f"{service}-{phase}-lines.txt").write_text(stream.getvalue(), encoding="utf8")
        # max_iterations=1 prevents the memory tool repeating short work silently.
        samples, result = memory_usage((workload, (), {}), interval=0.001,
                                       retval=True, max_iterations=1)
        assert result == expected
        metrics = {"service": service, "phase": phase, "rows": rows, "repeats": repeats,
                   "python": platform.python_version(), "platform": platform.platform(),
                   "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                   "seconds": durations, "median_seconds": statistics.median(durations),
                   "rss_start_mib": samples[0], "rss_peak_mib": max(samples),
                   "rss_delta_mib": max(samples) - samples[0], "memory_samples": samples,
                   "result_count": len(expected), "first_ids": expected[:5]}
        (output / f"{service}-{phase}.json").write_text(json.dumps(metrics, indent=2), encoding="utf8")
        print(json.dumps(metrics, indent=2))
        print(stream.getvalue()[:2200])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=["before", "after"], required=True)
    parser.add_argument("--service", choices=["threats", "audit", "reports", "all"], default="all")
    parser.add_argument("--rows", type=int, default=10000)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--output", type=Path, default=ROOT / "evidence/raw/profiling")
    args = parser.parse_args()
    if args.rows < 100 or args.repeats < 1:
        parser.error("rows must be >=100 and repeats >=1")
    for selected in (["threats", "audit", "reports"] if args.service == "all" else [args.service]):
        run(selected, args.phase, args.rows, args.repeats, args.output)


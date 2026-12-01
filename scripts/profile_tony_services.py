"""Repeatable profiling workloads for Tony's services (Sprint 2, requirement 4).

Each workload drives the *real* Flask application of one service through its
HTTP routes (Flask test client) against a freshly copied, seeded temporary
SQLite database, so every run starts from identical data. Calls to other
services are replaced by in-process fakes (token resolver, owner/asset
lookups) and audit delivery is disabled, so the measurements isolate the
service's own code. ``instance/security.db`` is never opened.

Usage (from the repository root)::

    python scripts/profile_tony_services.py assets --label before
    python scripts/profile_tony_services.py incidents --label after --tools timing,cpu
    python scripts/profile_tony_services.py all --label before

Outputs go to ``docs/tony-sprint2/profiling/<service>/<label>-<tool>.txt``.
Tools: ``timing`` (wall clock, N repeats), ``cpu`` (cProfile), ``line``
(line_profiler), ``memory`` (memory_profiler + tracemalloc peak).
"""
import argparse
import cProfile
import io
import os
import platform
import pstats
import random
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT_DIR = ROOT / "docs" / "tony-sprint2" / "profiling"
SCHEMA = (ROOT / "app" / "database" / "schema.sql").read_text(encoding="utf-8")
PASSWORD = "ProfilingPass123"
SEED = 435  # Fixed RNG seed: every run issues the same requests.

SIZES = {
    "users": {"users": 500, "logins": 20, "lists": 30, "profile_reads": 300, "updates": 50},
    "assets": {"assets": 2000, "lists": 30, "reads": 300, "name_searches": 100, "filter_searches": 100, "updates": 50},
    "incidents": {"incidents": 500, "notes_per_incident": 4, "lists": 20, "reads": 300, "creates": 50,
                  "notes": 100, "status_changes": 50},
}


# --------------------------------------------------------------------------- seeding
def _insert_users(db, rows):
    db.executemany(
        "INSERT INTO users(id, full_name, username, email, password_hash, department, role, account_status)"
        " VALUES(?,?,?,?,?,?,?, 'Active')", rows)


def seed_users(path):
    from werkzeug.security import generate_password_hash
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    # One real (default scrypt) hash reused for every account keeps seeding fast
    # while login still pays the production hashing cost.
    hashed = generate_password_hash(PASSWORD)
    rows = [(1, "Admin One", "admin", "admin@example.com", hashed, "IT", "Administrator")]
    rows += [(i, f"User {i}", f"user{i:04d}", f"user{i:04d}@example.com", hashed,
              ["IT", "HR", "Finance", "SOC"][i % 4], "Regular User") for i in range(2, SIZES["users"]["users"] + 1)]
    _insert_users(db, rows)
    db.commit()
    db.close()


def seed_assets(path, count):
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    _insert_users(db, [(1, "Admin One", "admin", "admin@example.com", "x", "IT", "Administrator")])
    types = ["Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource"]
    levels = ["Low", "Medium", "High", "Critical"]
    db.executemany(
        "INSERT INTO assets(name, asset_type, ip_address, operating_system, department, owner_id, location, criticality, status)"
        " VALUES(?,?,?,?,?,1,?,?,'Active')",
        [(f"asset-{i:05d}", types[i % 6], f"10.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}", "Ubuntu 24.04",
          ["IT", "HR", "Finance", "SOC"][i % 4], f"Rack {i % 40}", levels[i % 4]) for i in range(count)])
    db.commit()
    db.close()


def seed_incidents(path):
    size = SIZES["incidents"]
    seed_assets(path, 50)
    db = sqlite3.connect(path)
    _insert_users(db, [(2, "Analyst A", "analyst", "analyst@example.com", "x", "SOC", "Security Analyst"),
                       (3, "Analyst B", "analyst2", "analyst2@example.com", "x", "SOC", "Security Analyst"),
                       (4, "Reporter", "reporter", "reporter@example.com", "x", "HR", "Regular User")])
    severities = ["Low", "Medium", "High", "Critical"]
    db.executemany(
        "INSERT INTO incidents(title, description, category, severity, reporter_id, asset_id, assigned_analyst_id, status)"
        " VALUES(?,?,?,?,4,?,2,'Under Investigation')",
        [(f"Incident {i}", "Seeded incident for profiling", "Malware", severities[i % 4], 1 + i % 50)
         for i in range(size["incidents"])])
    db.executemany(
        "INSERT INTO investigation_notes(incident_id, analyst_id, content) VALUES(?, 2, ?)",
        [(incident, f"Note {n} for incident {incident}: containment and triage details")
         for incident in range(1, size["incidents"] + 1) for n in range(size["notes_per_incident"])])
    db.commit()
    db.close()


# --------------------------------------------------------------------------- apps
IDENTITIES = {
    "admin": {"id": 1, "role": "Administrator", "account_status": "Active"},
    "analyst": {"id": 2, "role": "Security Analyst", "account_status": "Active"},
    "reporter": {"id": 4, "role": "Regular User", "account_status": "Active"},
}


class FakeLookups:
    """In-process replacement for HTTP lookups to identity and assets."""

    users = {1: {"id": 1, "role": "Administrator", "account_status": "Active"},
             2: {"id": 2, "role": "Security Analyst", "account_status": "Active"},
             3: {"id": 3, "role": "Security Analyst", "account_status": "Active"},
             4: {"id": 4, "role": "Regular User", "account_status": "Active"}}

    def __init__(self, *_args, **_kwargs):
        pass

    def user(self, user_id):
        return self.users.get(user_id)

    def user_exists(self, user_id):
        return user_id in self.users or user_id == 1

    def asset(self, asset_id):
        return {"id": asset_id} if 1 <= asset_id <= 50 else None


def base_config(tmp, db_path):
    return {"TESTING": True, "DATABASE": str(db_path), "AUDIT_ENABLED": False,
            "AUDIT_OUTBOX": str(Path(tmp) / "outbox.db"), "NOTIFICATION_OUTBOX": str(Path(tmp) / "notify.db"),
            "NOTIFICATIONS_ENABLED": False, "FAULT_INJECTION_ENABLED": False}


def build_app(service, tmp, db_path):
    config = base_config(tmp, db_path)
    if service == "users":
        from app import create_app
        config.update(RATE_LIMIT_ENABLED=False, MFA_ENFORCE_USER_DELETE=False)
        return create_app(config)
    config["IDENTITY_RESOLVER"] = IDENTITIES.get
    if service == "assets":
        import app.services.assets.service as module
        from app.services.assets import create_app
        module.ServiceClient = FakeLookups
        # Profile the underlying read path, not the Sprint 2 cache.
        config["ASSET_CACHE_ENABLED"] = False
        return create_app(config)
    import app.services.incidents.service as module
    from app.services.incidents import create_app
    module.ServiceClient = FakeLookups
    return create_app(config)


# --------------------------------------------------------------------------- workloads
class Recorder:
    """Times each logical operation and checks the HTTP status."""

    def __init__(self):
        self.samples = defaultdict(list)

    def call(self, operation, fn, *args, expect=200, **kwargs):
        start = time.perf_counter()
        response = fn(*args, **kwargs)
        self.samples[operation].append((time.perf_counter() - start) * 1000)
        if response.status_code != expect:
            raise RuntimeError(f"{operation}: expected {expect}, got {response.status_code} {response.get_json()}")
        return response


def workload_users(client, rec):
    size, rng = SIZES["users"], random.Random(SEED)
    prefix = "/TonyAbiHaidar/users"
    token = None
    for _ in range(size["logins"]):
        token = rec.call("POST /login", client.post, prefix + "/login",
                         json={"identifier": "admin", "password": PASSWORD}).get_json()["access_token"]
    auth = {"Authorization": "Bearer " + token}
    for _ in range(size["lists"]):
        rec.call("GET /users", client.get, prefix, headers=auth)
    for _ in range(size["profile_reads"]):
        rec.call("GET /users/<username>", client.get, f"{prefix}/user{rng.randint(2, size['users']):04d}", headers=auth)
    for i in range(size["updates"]):
        rec.call("PUT /users/<id>", client.put, f"{prefix}/{rng.randint(2, size['users'])}", headers=auth,
                 json={"department": ["IT", "HR", "Finance", "SOC"][i % 4]})


def workload_assets(client, rec):
    size, rng = SIZES["assets"], random.Random(SEED)
    prefix, auth = "/TonyAbiHaidar/assets", {"Authorization": "Bearer admin"}
    for _ in range(size["lists"]):
        rec.call("GET /assets", client.get, prefix, headers=auth)
    for _ in range(size["reads"]):
        rec.call("GET /assets/<id>", client.get, f"{prefix}/{rng.randint(1, size['assets'])}", headers=auth)
    for _ in range(size["name_searches"]):
        rec.call("GET /assets/search?name", client.get, f"{prefix}/search?name=ASSET-0{rng.randint(0, 19):02d}", headers=auth)
    for i in range(size["filter_searches"]):
        level = ["Low", "Medium", "High", "Critical"][i % 4]
        rec.call("GET /assets/search?criticality", client.get, f"{prefix}/search?criticality={level}&department=HR", headers=auth)
    for i in range(size["updates"]):
        rec.call("PUT /assets/<id>", client.put, f"{prefix}/{rng.randint(1, size['assets'])}", headers=auth,
                 json={"status": ["Active", "Under Maintenance"][i % 2]})


def workload_incidents(client, rec):
    size, rng = SIZES["incidents"], random.Random(SEED)
    prefix = "/TonyAbiHaidar/incidents"
    admin, analyst, reporter = ({"Authorization": f"Bearer {r}"} for r in ("admin", "analyst", "reporter"))
    for _ in range(size["lists"]):
        rec.call("GET /incidents", client.get, prefix, headers=admin)
    for _ in range(size["reads"]):
        rec.call("GET /incidents/<id>", client.get, f"{prefix}/{rng.randint(1, size['incidents'])}", headers=analyst)
    created = []
    for i in range(size["creates"]):
        body = {"title": f"New incident {i}", "description": "Workload", "category": "Phishing",
                "severity": "High", "asset_id": 1 + i % 50}
        created.append(rec.call("POST /incidents", client.post, prefix, headers=reporter, json=body, expect=201).get_json()["id"])
    for _ in range(size["notes"]):
        rec.call("POST /incidents/<id>/notes", client.post, f"{prefix}/{rng.randint(1, size['incidents'])}/notes",
                 headers=analyst, json={"content": "Additional triage note"}, expect=201)
    for incident_id in created[:size["status_changes"]]:
        rec.call("PUT /incidents/<id>/status", client.put, f"{prefix}/{incident_id}/status", headers=admin,
                 json={"status": "Under Investigation"})


WORKLOADS = {"users": workload_users, "assets": workload_assets, "incidents": workload_incidents}
SEEDERS = {"users": seed_users, "assets": lambda p: seed_assets(p, SIZES["assets"]["assets"]), "incidents": seed_incidents}


def line_targets(service):
    """Functions inspected line by line (missing names are skipped after refactors)."""
    if service == "users":
        from app.services.users.repository import UserRepository
        from app.services.users.service import UserService
        names = [(UserService, "login"), (UserService, "_issue_session"), (UserService, "list_users"),
                 (UserService, "update_user"), (UserRepository, "create_session"), (UserRepository, "record_login"),
                 (UserRepository, "start_session")]
    elif service == "assets":
        from app.services.assets.repository import AssetRepository
        from app.services.assets.service import AssetService
        names = [(AssetService, "all"), (AssetService, "as_dict"), (AssetService, "search"),
                 (AssetRepository, "search"), (AssetRepository, "list_all")]
    else:
        from app.services.incidents.repository import IncidentRepository
        from app.services.incidents.service import IncidentService
        names = [(IncidentService, "list_all"), (IncidentService, "_detail"), (IncidentService, "get"),
                 (IncidentRepository, "notes"), (IncidentRepository, "notes_for")]
    return [getattr(owner, name) for owner, name in names if hasattr(owner, name)]


def memory_target(service):
    """(description, callable(app)) for the line-by-line memory report."""
    if service == "users":
        from app.services.users.service import UserService
        return "UserService.list_users (500 users)", UserService.list_users, lambda: (UserService(),)
    if service == "assets":
        from app.services.assets.service import AssetService
        return "AssetService.all (2000 assets)", AssetService.all, lambda: (AssetService(cache=None),)
    from app.services.incidents.service import IncidentService
    return ("IncidentService.list_all (500 incidents, 2000 notes)", IncidentService.list_all,
            lambda: (IncidentService(client=FakeLookups()),))


# --------------------------------------------------------------------------- runner
class Session:
    """Seeds a template database once, then hands out fresh copies."""

    def __init__(self, service):
        self.service = service
        self.tmp = tempfile.mkdtemp(prefix=f"tony-profile-{service}-")
        self.template = Path(self.tmp) / "template.db"
        SEEDERS[service](self.template)
        self.runs = 0

    def fresh_app(self):
        self.runs += 1
        db_path = Path(self.tmp) / f"run-{self.runs}.db"
        shutil.copyfile(self.template, db_path)
        return build_app(self.service, self.tmp, db_path)

    def run_workload(self, app=None):
        app = app or self.fresh_app()
        rec = Recorder()
        WORKLOADS[self.service](app.test_client(), rec)
        return rec

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def environment(service, label, repeats):
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        commit = "unknown"
    workload = ", ".join(f"{k}={v}" for k, v in SIZES[service].items())
    return (f"Service: {service}    Label: {label}    Git commit: {commit}\n"
            f"Date: {datetime.now().isoformat(timespec='seconds')}    Python {platform.python_version()} "
            f"on {platform.system()} {platform.release()} ({platform.machine()}, {os.cpu_count()} CPUs)\n"
            f"Workload: {workload}; RNG seed {SEED}; fresh copy of the seeded DB per run; timing repeats={repeats}\n"
            + "-" * 100 + "\n")


def tool_timing(session, repeats):
    session.run_workload()  # warm-up (imports, first-connection costs)
    totals, per_op = [], defaultdict(list)
    for _ in range(repeats):
        start = time.perf_counter()
        rec = session.run_workload()
        totals.append((time.perf_counter() - start) * 1000)
        for op, samples in rec.samples.items():
            per_op[op].extend(samples)
    lines = [f"Whole workload: mean {statistics.mean(totals):.1f} ms, stdev "
             f"{statistics.pstdev(totals):.1f} ms, min {min(totals):.1f} ms over {repeats} runs\n",
             f"{'operation':<32}{'count':>7}{'mean ms':>10}{'median ms':>11}{'p95 ms':>9}{'total ms':>11}"]
    for op, samples in per_op.items():
        ordered = sorted(samples)
        lines.append(f"{op:<32}{len(samples):>7}{statistics.mean(samples):>10.3f}{statistics.median(samples):>11.3f}"
                     f"{ordered[int(len(ordered) * 0.95) - 1]:>9.3f}{sum(samples):>11.1f}")
    return "\n".join(lines) + "\n"


def tool_cpu(session, _repeats):
    app = session.fresh_app()
    profiler = cProfile.Profile()
    profiler.enable()
    session.run_workload(app)
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out).strip_dirs()
    out.write("Top 25 functions by CUMULATIVE time\n")
    stats.sort_stats("cumulative").print_stats(25)
    out.write("\nTop 15 functions by INTERNAL (self) time\n")
    stats.sort_stats("tottime").print_stats(15)
    return out.getvalue()


def tool_line(session, _repeats):
    from line_profiler import LineProfiler
    profiler = LineProfiler(*line_targets(session.service))
    app = session.fresh_app()
    profiler.runcall(session.run_workload, app)
    out = io.StringIO()
    profiler.print_stats(stream=out, stripzeros=True)
    return out.getvalue()


def tool_memory(session, _repeats):
    from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results
    out = io.StringIO()
    app = session.fresh_app()
    baseline = memory_usage(-1, interval=0.01, timeout=0.2, max_usage=True)
    peak = memory_usage((session.run_workload, (app,)), interval=0.005, max_usage=True)
    out.write(f"memory_profiler: process RSS before workload {baseline:.1f} MiB, peak during workload {peak:.1f} MiB "
              f"(+{peak - baseline:.1f} MiB)\n\n")
    description, function, make_args = memory_target(session.service)
    with app.test_request_context():
        tracemalloc.start()
        function(*make_args())
        current, traced_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        out.write(f"tracemalloc: {description}: peak {traced_peak / 1024:.1f} KiB allocated during one call "
                  f"(still held after return: {current / 1024:.1f} KiB)\n\n")
        profiler = MemoryLineProfiler()
        wrapped = profiler(function)
        wrapped(*make_args())
        out.write(f"memory_profiler line-by-line for {description}:\n")
        show_results(profiler, stream=out, precision=2)
    return out.getvalue()


TOOLS = {"timing": tool_timing, "cpu": tool_cpu, "line": tool_line, "memory": tool_memory}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("service", choices=["users", "assets", "incidents", "all"])
    parser.add_argument("--label", default="before", help="before / after (used in output file names)")
    parser.add_argument("--tools", default="timing,cpu,line,memory")
    parser.add_argument("--repeats", type=int, default=5, help="timing repeats")
    args = parser.parse_args()
    services = ["users", "assets", "incidents"] if args.service == "all" else [args.service]
    for service in services:
        session = Session(service)
        try:
            folder = OUT_DIR / service
            folder.mkdir(parents=True, exist_ok=True)
            for tool in args.tools.split(","):
                started = time.perf_counter()
                report = environment(service, args.label, args.repeats) + TOOLS[tool](session, args.repeats)
                target = folder / f"{args.label}-{tool}.txt"
                target.write_text(report, encoding="utf-8")
                print(f"[{service}] {tool:<7} -> {target.relative_to(ROOT)} ({time.perf_counter() - started:.1f} s)")
                if tool == "timing":
                    print(report.split("-" * 100 + "\n", 1)[1])
        finally:
            session.close()


if __name__ == "__main__":
    main()

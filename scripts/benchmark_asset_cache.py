"""Measure the effect of the asset read cache (Sprint 2 caching evidence).

Two modes:

``inprocess`` (default)
    Builds the real assets app twice against the same temporary database
    seeded with ``--assets`` rows (cache disabled, then enabled), uses a fake
    identity resolver so no other service is needed, and sends the same
    ``--requests`` reads to each. Nothing touches ``instance/security.db``.

``live``
    Sends reads to a running assets service and reports the server-side time
    from the ``Server-Timing`` header plus the ``X-Cache`` outcome. Supply an
    administrator token with ``--token`` or the ``ADMIN_TOKEN`` variable.

Examples::

    python scripts/benchmark_asset_cache.py --assets 2000 --requests 200
    python scripts/benchmark_asset_cache.py live --requests 50
"""
import argparse
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def summarize(label, samples):
    ordered = sorted(samples)
    p95 = ordered[max(0, int(len(ordered) * 0.95) - 1)]
    print(f"  {label:<26} n={len(samples):<4} mean={statistics.mean(samples):8.3f} ms  "
          f"median={statistics.median(samples):8.3f} ms  p95={p95:8.3f} ms")
    return statistics.mean(samples)


def seed(db_path, count):
    import sqlite3
    from app.database.connection import init_db  # noqa: F401 - schema path
    schema = (ROOT / "app" / "database" / "schema.sql").read_text(encoding="utf-8")
    db = sqlite3.connect(db_path)
    db.executescript(schema)
    db.execute("INSERT INTO users(full_name,username,email,password_hash,department,role) "
               "VALUES('Bench Admin','bench','bench@example.com','x','IT','Administrator')")
    types = ["Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource"]
    levels = ["Low", "Medium", "High", "Critical"]
    db.executemany(
        "INSERT INTO assets(name,asset_type,ip_address,operating_system,department,owner_id,location,criticality,status)"
        " VALUES(?,?,?,?,?,1,?,?, 'Active')",
        [(f"asset-{i:05d}", types[i % 6], f"10.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}",
          "Ubuntu 24.04", ["IT", "Finance", "HR", "SOC"][i % 4], f"Rack {i % 40}", levels[i % 4])
         for i in range(count)])
    db.commit()
    db.close()


def inprocess(args):
    from app.services.assets import create_app
    tmp = tempfile.mkdtemp(prefix="asset-cache-bench-")
    db_path = os.path.join(tmp, "bench.db")
    seed(db_path, args.assets)
    identity = {"id": 1, "role": "Administrator", "account_status": "Active"}
    headers = {"Authorization": "Bearer bench"}
    paths = {"GET /assets (list)": "/TonyAbiHaidar/assets",
             "GET /assets/<id>": "/TonyAbiHaidar/assets/7",
             "GET /assets/search": "/TonyAbiHaidar/assets/search?criticality=High&department=HR"}
    print(f"Workload: {args.assets} assets, {args.requests} requests per endpoint, Python {sys.version.split()[0]}")
    results = {}
    for enabled in (False, True):
        app = create_app({"TESTING": True, "DATABASE": db_path, "AUDIT_ENABLED": False,
                          "AUDIT_OUTBOX": os.path.join(tmp, "outbox.db"),
                          "IDENTITY_RESOLVER": lambda _t: identity,
                          "ASSET_CACHE_ENABLED": enabled, "ASSET_CACHE_TTL": 300})
        client = app.test_client()
        print(f"\nCache {'ENABLED' if enabled else 'DISABLED'}:")
        for label, path in paths.items():
            samples, outcomes = [], {}
            for _ in range(args.requests):
                start = time.perf_counter()
                response = client.get(path, headers=headers)
                samples.append((time.perf_counter() - start) * 1000)
                assert response.status_code == 200, response.get_json()
                outcome = response.headers.get("X-Cache", "?")
                outcomes[outcome] = outcomes.get(outcome, 0) + 1
            results[(enabled, label)] = summarize(label, samples)
            print(f"  {'':<26} X-Cache counts: {outcomes}")
        if enabled:
            print("  Cache stats:", json.dumps(app.extensions["asset_cache"].stats()))
    print("\nMean response time improvement (cache enabled vs disabled):")
    for label in paths:
        before, after = results[(False, label)], results[(True, label)]
        print(f"  {label:<26} {before:8.3f} ms -> {after:8.3f} ms  ({(before - after) / before * 100:5.1f}% faster)")


def live(args):
    token = args.token or os.getenv("ADMIN_TOKEN")
    if not token:
        sys.exit("Provide --token or set ADMIN_TOKEN to an administrator bearer token")
    base = args.url.rstrip("/")

    def call(method, path):
        request = Request(base + path, method=method, headers={"Authorization": "Bearer " + token})
        start = time.perf_counter()
        with urlopen(request, timeout=10) as response:
            response.read()
            elapsed = (time.perf_counter() - start) * 1000
            timing = response.headers.get("Server-Timing", "app;dur=nan").split("dur=")[-1]
            return response.headers.get("X-Cache", "-"), float(timing), elapsed

    call("POST", "/cache/clear")
    for path in ("", "/search?criticality=High"):
        miss = call("GET", path)
        hits = [call("GET", path) for _ in range(args.requests)]
        print(f"GET {path or '/'}: first request X-Cache={miss[0]} server={miss[1]:.2f} ms total={miss[2]:.2f} ms")
        summarize("server time on HITs", [h[1] for h in hits])
        summarize("client time on HITs", [h[2] for h in hits])
        print("  X-Cache values:", sorted({h[0] for h in hits}))
    with urlopen(Request(base + "/cache/stats", headers={"Authorization": "Bearer " + token}), timeout=10) as r:
        print("Cache stats:", r.read().decode())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", nargs="?", choices=("inprocess", "live"), default="inprocess")
    parser.add_argument("--assets", type=int, default=2000, help="rows to seed (inprocess)")
    parser.add_argument("--requests", type=int, default=200, help="requests per endpoint")
    parser.add_argument("--url", default="http://127.0.0.1:5007/TonyAbiHaidar/assets")
    parser.add_argument("--token", help="administrator bearer token (live)")
    args = parser.parse_args()
    (live if args.mode == "live" else inprocess)(args)


if __name__ == "__main__":
    main()

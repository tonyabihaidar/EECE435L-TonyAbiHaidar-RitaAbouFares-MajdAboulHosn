"""Cause three real Prometheus alert types to fire for all Rita services."""
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect_live_evidence import COMPOSE, OUT, ROOT, SERVICES, http, save, shell, wait_ready
from dotenv import dotenv_values


def alerts():
    status, result = http("GET", "http://127.0.0.1:19090/api/v1/alerts")
    assert status == 200
    return result


def firing(name):
    result = alerts()
    targets = {a["labels"]["service"] for a in result["data"]["alerts"]
               if a["labels"]["alertname"] == name and a["state"] == "firing"}
    if targets == set(SERVICES):
        save("alert-" + name, result)
        return True
    return False


def main():
    shell("monitoring-rule-validation", "exec", "-T", "prometheus", "promtool", "check", "rules", "/etc/prometheus/alerts.yml")
    status, targets = http("GET", "http://127.0.0.1:19090/api/v1/targets")
    save("prometheus-targets", targets)
    assert status == 200 and all(t["health"] == "up" for t in targets["data"]["activeTargets"])
    shell("alert-services-stop", "stop", *SERVICES)
    try:
        for _ in range(30):
            if firing("RitaServiceUnavailable"):
                break
            time.sleep(2)
        else:
            raise RuntimeError("Service unavailable alert did not fire")
    finally:
        shell("alert-services-restart", "start", *SERVICES)
    for service in SERVICES:
        wait_ready(service)
    tokens = json.loads((ROOT / ".local/demo-sessions.json").read_text())
    config = dotenv_values(ROOT / ".env.rita")
    # Establish counters in two successive scrapes before evaluating rate().
    for port, path in SERVICES.values():
        assert http("GET", f"http://127.0.0.1:{port}" + path, tokens["admin"])[0] == 200
    time.sleep(11)
    with ThreadPoolExecutor(max_workers=12) as pool:
        for fault, alert, deadline in [("500", "RitaHighErrorRate", 60), ("slow", "RitaHighLatency", 100)]:
            end = time.monotonic() + deadline
            sent = 0
            while time.monotonic() < end:
                calls = []
                for port, path in SERVICES.values():
                    for _ in range(3 if fault == "slow" else 1):
                        calls.append(pool.submit(http, "GET", f"http://127.0.0.1:{port}" + path, tokens["admin"],
                                                 headers={"X-Demo-Control": config["DEMO_CONTROL_TOKEN"], "X-Demo-Fault": fault}))
                for call in calls:
                    status, _ = call.result()
                    assert status == (500 if fault == "500" else 200)
                sent += len(calls)
                if firing(alert):
                    save("alert-load-" + fault, {"operation": fault, "requests_sent": sent,
                                                "duration_seconds": deadline - max(0, end - time.monotonic()),
                                                "services": list(SERVICES), "outcome": "Alert firing on all three services"})
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError(alert + " did not fire")
    # Recovery evidence: stop fault traffic and allow the one-minute windows to expire.
    for _ in range(45):
        result = alerts()
        if not any(a["state"] == "firing" for a in result["data"]["alerts"]):
            save("alerts-recovered", result)
            break
        time.sleep(2)
    else:
        raise RuntimeError("Alerts did not recover")
    print("All three alert types fired for all three services and recovered", flush=True)


if __name__ == "__main__":
    main()

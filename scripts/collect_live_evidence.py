"""Execute real HTTP, container lifecycle and enhancement demonstrations locally.

Raw execution records go to ignored evidence/raw. Tokens go only to ignored
.local/demo-sessions.json. Fault injection exists only in the evidence wrapper.
"""
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence/raw"
COMPOSE = ["docker", "compose", "-f", "compose.rita.yml", "-f", "compose.rita-evidence.yml"]
SERVICES = {"threats": (15001, "/RitaAbouFares/threats"),
            "audit": (15002, "/RitaAbouFares/logs"), "reports": (15003, "/RitaAbouFares/reports/analytics")}


def http(method, url, token=None, data=None, headers=None):
    fields = {"Accept": "application/json", **(headers or {})}
    if token:
        fields["Authorization"] = "Bearer " + token
    body = None if data is None else json.dumps(data).encode()
    if body is not None:
        fields["Content-Type"] = "application/json"
    req = Request(url, data=body, method=method, headers=fields)
    try:
        response = urlopen(req, timeout=8)
    except HTTPError as exc:
        response = exc
    with response:
        raw = response.read().decode()
        try:
            result = json.loads(raw)
        except ValueError:
            result = raw
        return response.status, result


def save(name, payload):
    (OUT / (name + ".json")).write_text(json.dumps(payload, indent=2), encoding="utf8")
    print(name, flush=True)


def shell(name, *arguments):
    result = subprocess.run(COMPOSE + list(arguments), cwd=ROOT, capture_output=True, text=True)
    payload = {"command": subprocess.list2cmdline(COMPOSE + list(arguments)), "exit_code": result.returncode,
               "output": result.stdout + result.stderr}
    save(name, payload)
    if result.returncode:
        raise RuntimeError(payload["output"])
    return payload


def request_record(name, method, url, token=None, data=None, headers=None, expected=200):
    start = time.perf_counter()
    status, body = http(method, url, token, data, headers)
    safe_headers = {key: ("<local demonstration control>" if key == "X-Demo-Control" else value)
                    for key, value in (headers or {}).items()}
    if token:
        safe_headers["Authorization"] = "Bearer <local demonstration session>"
    record = {"executed_at": datetime.now(timezone.utc).isoformat(), "method": method, "url": url,
              "headers": safe_headers, "request_body": data, "status": status, "response": body,
              "elapsed_seconds": time.perf_counter() - start}
    save(name, record)
    assert status == expected, record
    return body


def wait_ready(service):
    port = SERVICES[service][0]
    for _ in range(40):
        try:
            if http("GET", f"http://127.0.0.1:{port}/metrics")[0] == 200:
                return
        except (OSError, URLError):
            pass
        time.sleep(0.5)
    raise RuntimeError("Service failed to recover: " + service)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    config = dotenv_values(ROOT / ".env.rita")
    tokens = {}
    for role in ["admin", "auditor", "analyst", "regular"]:
        status, result = http("POST", "http://127.0.0.1:15000/TonyAbiHaidar/users/login",
                              data={"identifier": "rita-demo-" + role, "password": config["DEMO_PASSWORD"]})
        assert status == 200, result
        tokens[role] = result["access_token"]
    (ROOT / ".local").mkdir(exist_ok=True)
    (ROOT / ".local/demo-sessions.json").write_text(json.dumps(tokens))
    control = {"X-Demo-Control": config["DEMO_CONTROL_TOKEN"], "X-Demo-Fault": "500"}
    for service, (port, path) in SERVICES.items():
        url = f"http://127.0.0.1:{port}" + path
        bad = url + ("/search?severity=Urgent" if service == "threats" else "/search?user_id=invalid" if service == "audit" else "?days=0")
        request_record(service + "-http-400", "GET", bad, tokens["admin"], expected=400)
        request_record(service + "-http-401", "GET", url, expected=401)
        request_record(service + "-http-403", "GET", url, tokens["regular"], expected=403)
        missing = f"http://127.0.0.1:{port}" + (path + "/999999" if service != "reports" else "/RitaAbouFares/reports/missing")
        request_record(service + "-http-404", "GET", missing, tokens["admin"], expected=404)
        request_record(service + "-http-500", "GET", url, tokens["admin"], headers=control, expected=500)
    shell("identity-stop", "stop", "identity")
    try:
        for service, (port, path) in SERVICES.items():
            request_record(service + "-http-503", "GET", f"http://127.0.0.1:{port}" + path, tokens["admin"], expected=503)
    finally:
        shell("identity-restart", "start", "identity")
    time.sleep(2)
    feed_url = "http://127.0.0.1:15001/RitaAbouFares/threats/feed/import"
    request_record("feed-import", "POST", feed_url, tokens["admin"], data={})
    request_record("feed-duplicate", "POST", feed_url, tokens["admin"], data={})
    request_record("feed-normalized-records", "GET", "http://127.0.0.1:15001/RitaAbouFares/threats", tokens["admin"])
    for mode, expected in [("invalid", 502), ("timeout", 504), ("unavailable", 502), ("normal", 200)]:
        shell("feed-mode-" + mode, "exec", "-T", "feed", "python", "-c",
              f"from urllib.request import Request,urlopen;print(urlopen(Request('http://127.0.0.1:5090/mode/{mode}',method='POST')).read().decode())")
        request_record("feed-" + mode, "POST", feed_url, tokens["admin"], data={}, expected=expected)
    request_record("analytics-live", "GET", "http://127.0.0.1:15003/RitaAbouFares/reports/analytics?days=7", tokens["auditor"])
    request_record("reports-summary-live", "GET", "http://127.0.0.1:15003/RitaAbouFares/reports/summary", tokens["admin"])
    shell("container-status", "ps", "-a")
    shell("container-logs", "logs", "--tail=12", "threats", "audit", "reports")
    before = http("GET", "http://127.0.0.1:15001/RitaAbouFares/threats", tokens["admin"])[1]
    for service in SERVICES:
        shell(service + "-stop", "stop", service)
        shell(service + "-stopped-status", "ps", "-a", service)
        shell(service + "-restart", "start", service)
        wait_ready(service)
        request_record(service + "-recovered", "GET", f"http://127.0.0.1:{SERVICES[service][0]}" + SERVICES[service][1], tokens["admin"])
    after = http("GET", "http://127.0.0.1:15001/RitaAbouFares/threats", tokens["admin"])[1]
    assert before["items"] == after["items"]
    save("persistent-data", {"operation": "Threat records survive container stop/start", "before_ids": [r["id"] for r in before["items"]],
                             "after_ids": [r["id"] for r in after["items"]], "equal": True})
    for service, (port, _) in SERVICES.items():
        status, body = http("GET", f"http://127.0.0.1:{port}/metrics")
        save(service + "-metrics", {"url": f"http://127.0.0.1:{port}/metrics", "status": status, "response": body})
    print("Live evidence complete", flush=True)


if __name__ == "__main__":
    main()

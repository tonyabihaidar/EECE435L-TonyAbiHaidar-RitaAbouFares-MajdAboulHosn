"""Prepare excerpts of genuine execution files for report screenshots."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "evidence/raw"
PAGES = []
LABELS = {"threats": "Threat Intelligence", "audit": "Security Audit Logging", "reports": "Security Reports", "all": "Services 4 to 6"}


def read(path):
    return (ROOT / path).read_text(encoding="utf-8-sig", errors="replace")


def clean(value):
    value = re.sub(r"\x1b\[[0-9;]*m", "", str(value))
    value = value.replace("\u00e2\u20ac\u00a6", "...")
    value = re.sub(re.escape(str(ROOT)), "<project>", value, flags=re.I)
    return value


def add(identifier, service, requirement, operation, blocks, sources=()):
    PAGES.append(dict(id=identifier, service=service, requirement=requirement, operation=operation,
                      title=f"Rita Abou Fares | {LABELS[service]} | {requirement}",
                      blocks=[dict(label=label, text=clean(text)) for label, text in blocks],
                      sources=[dict(path=path, sha256=hashlib.sha256((ROOT / path).read_bytes()).hexdigest()) for path in sources]))


def j(path):
    return json.loads(read(path))


def pretty(value):
    rendered = json.dumps(value, indent=2, ensure_ascii=True)
    # Numeric arrays are displayed inline; underlying JSON files remain intact.
    return re.sub(r"\[\n\s+([-0-9.,\s]+)\n\s*\]", lambda m: "[" + " ".join(m[1].split()) + "]", rendered)


def main():
    for service, module in [("threats", "threats"), ("audit", "audit_logs"), ("reports", "reports")]:
        for tool in ["pyb", "make"]:
            path = f"evidence/raw/{service}-{tool}.txt"
            text = read(path)
            if tool == "pyb":
                selected = "\n".join(text.splitlines()[:8] + ["[... intermediate execution output retained in the log ...]"] + text.splitlines()[-20:])
            else:
                selected = "\n".join(line for line in text.splitlines() if any(key in line for key in
                    ["Directory:", "Command:", "service_build.py", "Compiled", "Cleaned", "passed", "skipped", "failed", "Package created", "Files:", "SHA256:", "Exit code:"]))
            add(f"{service}-{tool}", service, "1 Automated build", tool + " execution", [(tool + " captured output", selected)], [path])
        manifest = j(f"app/services/{module}/target/manifest.json")
        preview = {key: value for key, value in manifest.items() if key != "files"}
        preview["file_count"] = len(manifest["files"])
        preview["files_excerpt"] = dict(list(manifest["files"].items())[:4])
        add(service + "-package", service, "1 Automated build", "Generated package manifest", [("Generated manifest contents excerpt", pretty(preview))],
            [f"app/services/{module}/target/manifest.json"])
        log = read(f"evidence/raw/{service}-make.txt")
        begin = log.find("test session starts")
        lines = [line for line in log.splitlines() if "app\\services" in line or "app/services" in line or any(x in line for x in
                 ["passed", "failed", "skipped", "Coverage", "coverage", "TOTAL", "test session", "collected", "platform", "junit", "tests.xml"]) ]
        lines = [line for line in lines if "Requirement already" not in line and "Collecting" not in line]
        add(service + "-tests", service, "2 Pytest", "Controlled service tests and coverage", [("make test captured output excerpt", "\n".join(lines[-24:]))],
            [f"evidence/raw/{service}-make.txt"])
        docker = read("evidence/raw/docker-build.txt")
        matching = [line for line in docker.splitlines() if f"[{service}" in line or
                    line.startswith("#") and f"security-{service}:2.0.0" in line or
                    f"Image security-{service}:2.0.0 Built" in line]
        status = j("evidence/raw/container-status.json")["output"]
        matching_status = "\n".join(line for line in status.splitlines() if
                                      line.startswith(f"rita-sprint2-{service}-") or line.startswith("NAME"))
        logs = j("evidence/raw/container-logs.json")["output"]
        logs = "\n".join(line for line in logs.splitlines() if line.startswith(service + "-"))
        add(service + "-docker", service, "3 Docker", "Image container port mapping and logs", [
            ("Image build excerpt", "\n".join(matching[-9:])), ("docker compose ps", matching_status), ("Container logs excerpt", logs[-1600:])],
            ["evidence/raw/docker-build.txt", "evidence/raw/container-status.json", "evidence/raw/container-logs.json"])
        recovered = j(f"evidence/raw/{service}-recovered.json")
        response = recovered["response"]
        if "items" in response:
            response = {"pagination": response["pagination"], "returned_ids": [r["id"] for r in response["items"]]}
        else:
            response = {key: response[key] for key in ["incident_count", "mean_resolution_seconds", "vulnerability_count"]}
        add(service + "-restart", service, "3 Docker", "Stopped container and successful recovery", [
            ("Stop command", j(f"evidence/raw/{service}-stop.json")["command"]),
            ("Stopped container status", j(f"evidence/raw/{service}-stopped-status.json")["output"]),
            ("Restart command", j(f"evidence/raw/{service}-restart.json")["command"]),
            ("Actual request after restart", pretty({"url": recovered["url"], "status": recovered["status"], "response_excerpt": response}))],
            [f"evidence/raw/{service}-recovered.json", f"evidence/raw/{service}-stopped-status.json"])
        before, after = [j(f"evidence/raw/profiling/{service}-{phase}.json") for phase in ["before", "after"]]
        fields = ["rows", "repeats", "python", "median_seconds", "seconds", "result_count", "first_ids"]
        cpu_blocks = []
        for phase, metrics in [("before", before), ("after", after)]:
            cpu = read(f"evidence/raw/profiling/{service}-{phase}-cpu.txt")
            cpu_blocks.append((phase.title() + " repeated workload", pretty({key: metrics[key] for key in fields})))
            expensive = [line for line in cpu.splitlines() if "/app/services/" in line.replace("\\", "/") or
                         any(name in line for name in ["fetchall", "dataclasses.py", "sqlite3.Connection"])]
            cpu_blocks.append((phase.title() + " cProfile service functions cumulative excerpt",
                               "\n".join(cpu.splitlines()[:6] + expensive)))
        add(service + "-cpu", service, "4 Profiling", "Repeated workload and CPU comparison", cpu_blocks,
            [f"evidence/raw/profiling/{service}-{phase}{suffix}" for phase in ["before", "after"] for suffix in [".json", "-cpu.txt"]])
        blocks = []
        for phase in ["before", "after"]:
            source = read(f"evidence/raw/profiling/{service}-{phase}-lines.txt")
            function = ("ReportsService._timestamp" if service == "reports" else
                        ("ThreatService.list_threats" if service == "threats" else "AuditLogService.as_dict") if phase == "before" else
                        "ThreatService.page" if service == "threats" else "AuditLogService.page")
            position = source.find("Function: " + function)
            beginning = source.rfind("Total time:", 0, position)
            excerpt = source[beginning:].split("\n\nTotal time:")[0]
            excerpt = source.splitlines()[0] + "\n" + excerpt
            blocks.append((phase.title() + " line_profiler output", excerpt))
        add(service + "-lines", service, "4 Profiling", "Expensive lines before and after", blocks,
            [f"evidence/raw/profiling/{service}-{phase}-lines.txt" for phase in ["before", "after"]])
        keys = ["rss_start_mib", "rss_peak_mib", "rss_delta_mib", "memory_samples"]
        add(service + "-memory", service, "4 Profiling", "memory_profiler sampled resident memory", [
            ("Before memory_usage interval 0.001 seconds", pretty({key: before[key] for key in keys})),
            ("After same procedure", pretty({key: after[key] for key in keys}))],
            [f"evidence/raw/profiling/{service}-{phase}.json" for phase in ["before", "after"]])
        for kind in ["msi", "deb"]:
            path = f"evidence/raw/{service}-{kind}.txt"
            contents = read(path)
            if kind == "deb":
                lines = contents.splitlines()
                contents = "\n".join(lines[:16] + ["[... package file listing retained in the log ...]"] + lines[-8:])
            add(f"{service}-{kind}", service, "Lab 11 packaging", kind.upper() + " build install and verify", [("Actual packaging and installation output", contents)], [path])
    # The Postman collection is executed by Postman's Newman runtime.
    for source in ["postman-available", "postman-outage"]:
        data = j("evidence/raw/" + source + ".json")
        for record in data["records"]:
            service = record["request_name"].split()[0]
            status = record["status"]
            preview = {key: record[key] for key in ["method", "url", "headers", "request_body", "status", "response", "assertions", "elapsed_ms"]}
            # Exclude generic transport headers so the screenshot focuses on inputs.
            preview["headers"] = {h["key"]: h["value"] for h in preview["headers"] if h["key"].lower() in {"authorization", "x-demo-fault", "x-demo-control"}}
            preview["response"] = json.loads(preview["response"])
            preview["assertions"] = {a["name"]: a["passed"] for a in preview["assertions"]}
            add(f"{service}-http-{status}", service, "5 HTTP error handling", f"Postman Newman HTTP {status}",
                [("Postman Newman " + data["version"] + " actual request and response", pretty(preview))], ["evidence/raw/" + source + ".json"])
    for name in ["feed-import-fresh", "feed-normalized-records", "feed-duplicate", "feed-invalid", "feed-timeout", "feed-unavailable"]:
        path = "evidence/raw/" + name + ".json"
        if not (ROOT / path).exists():
            continue
        data = j(path)
        if name == "feed-normalized-records":
            data["response"] = {"pagination": data["response"]["pagination"], "items": [
                {key: r[key] for key in ["id", "threat_type", "threat_value", "source", "severity"]} for r in data["response"]["items"]]}
        add(name, "threats", "6 External threat intelligence feed", name.replace("feed-", "").replace("-", " "), [("Executed HTTP record", pretty(data))], [path])
    data = j("evidence/raw/analytics-live.json")
    add("analytics-live", "reports", "6 Security data analytics", "Live cross-service analytical output", [("Actual API response", pretty(data))], ["evidence/raw/analytics-live.json"])
    for alert in ["RitaServiceUnavailable", "RitaHighErrorRate", "RitaHighLatency"]:
        path = "evidence/raw/alert-" + alert + ".json"
        data = j(path)
        data["data"]["alerts"] = [a for a in data["data"]["alerts"] if a["labels"]["alertname"] == alert]
        add(alert, "all", "6 Prometheus monitoring and alerting", alert + " firing on all three services", [("Prometheus API response filtered by alertname", pretty(data))], [path])
    add("alerts-recovered", "all", "6 Prometheus monitoring and alerting", "Recovered alerts and valid rules", [
        ("promtool check rules", j("evidence/raw/monitoring-rule-validation.json")["output"]),
        ("Prometheus API after recovery", pretty(j("evidence/raw/alerts-recovered.json")))],
        ["evidence/raw/monitoring-rule-validation.json", "evidence/raw/alerts-recovered.json"])
    for service in LABELS.keys() - {"all"}:
        data = j(f"evidence/raw/{service}-metrics.json")
        lines = [line for line in data["response"].splitlines() if ("requests_total{" in line or "duration_seconds_count{" in line)]
        add(service + "-metrics", service, "6 Prometheus monitoring and alerting", "Real request metrics scrape", [("GET " + data["url"] + " returned " + str(data["status"]), "\n".join(lines[:16]))], [f"evidence/raw/{service}-metrics.json"])
    network = j("evidence/raw/docker-network.json")[0]
    add("network-storage", "all", "3 Docker", "Docker network and persistent storage", [
        ("docker network inspect excerpt", pretty({"Name": network["Name"], "Driver": network["Driver"],
            "Containers": [entry["Name"] for entry in network["Containers"].values()]})),
        ("Docker images", read("evidence/raw/docker-images.txt")),
        ("Audit volume mount", pretty(j("evidence/raw/docker-audit-storage.json"))),
        ("Persistent threat data after stop and start", pretty(j("evidence/raw/persistent-data.json")))],
        ["evidence/raw/docker-network.json", "evidence/raw/docker-images.txt", "evidence/raw/docker-audit-storage.json", "evidence/raw/persistent-data.json"])
    for phase in ["sprint1", "local"]:
        path = "evidence/raw/git-" + phase + "-history.txt"
        add("git-" + phase, "all", "Git history", phase + " history", [("Actual local git log graph", read(path))], [path])
    add("query-plans", "all", "4 Profiling", "SQLite index query plans", [
        ("EXPLAIN QUERY PLAN on disposable initialized schemas", pretty(j("evidence/raw/query-plans.json")))],
        ["evidence/raw/query-plans.json"])
    scan = j("evidence/raw/bandit.json")
    counts = scan["metrics"]["_totals"]
    add("local-quality-stages", "all", "Lab 10 pipeline preparation", "Local stage commands and quality checks", [
        ("Measured local quality command exits", pretty(j("evidence/raw/local-quality.json"))),
        ("Bandit measured totals", pretty(counts)),
        ("Complete Pytest execution summary", "\n".join(read("evidence/raw/all-tests.txt").splitlines()[-5:]))], ["evidence/raw/local-quality.json", "evidence/raw/bandit.json", "evidence/raw/all-tests.txt"])
    pipeline = read("evidence/raw/jenkins-build-5-console.txt")
    if "Finished: SUCCESS" not in pipeline:
        raise ValueError("The Jenkins execution has not succeeded")
    selected = [line for line in pipeline.splitlines() if any(value in line for value in
                ["{ (", "passed", "Total coverage:", "Installed ", "installed runtime GET", "Finished:"])]
    add("jenkins-executed", "all", "Lab 10 continuous integration", "Successful Jenkins build and deployment", [
        ("Observed Jenkins build metadata", pretty(j("evidence/raw/jenkins-result.json"))),
        ("Actual Jenkins console excerpt", "\n".join(selected))],
        ["evidence/raw/jenkins-result.json", "evidence/raw/jenkins-build-5-console.txt"])
    # Keep every screenshot readable at report width by paginating long outputs.
    fragments = []
    for original in PAGES:
        blocks = []
        for block in original["blocks"]:
            physical = []
            for line in block["text"].splitlines():
                physical.extend([line[i:i + 88] for i in range(0, max(1, len(line)), 88)])
            for offset in range(0, len(physical), 25):
                blocks.append(dict(label=block["label"] + (" continued" if offset else ""),
                                   text="\n".join(physical[offset:offset + 25])))
        current, used, parts = [], 0, []
        for block in blocks:
            height = len(block["text"].splitlines()) + 3
            if current and used + height > 36:
                parts.append(current)
                current, used = [], 0
            current.append(block)
            used += height
        if current:
            parts.append(current)
        for number, part in enumerate(parts, 1):
            item = {**original, "family": original["id"], "blocks": part}
            item["id"] = original["id"] + (f"--{number}" if number > 1 else "")
            if len(parts) > 1:
                item["operation"] += f" part {number} of {len(parts)}"
            fragments.append(item)
    (ROOT / ".local/evidence-pages.json").write_text(json.dumps(fragments, indent=2), encoding="utf8")
    print(f"Prepared {len(fragments)} readable execution evidence pages")


if __name__ == "__main__":
    main()

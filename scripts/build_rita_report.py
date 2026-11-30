"""Create Rita Abou Fares Sprint II report with execution images embedded in place."""
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

from docx import Document
from docx.enum.section import WD_ORIENT, WD_SECTION_START
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "evidence/raw"
OUT = ROOT / "reports"
SHOTS = ROOT / "evidence/screenshots"
SERVICES = [("threats", "threats", "Threat Intelligence", 5001, 15001),
            ("audit", "audit_logs", "Security Audit Logging", 5002, 15002),
            ("reports", "reports", "Security Reports", 5003, 15003)]
PAGES = json.loads((ROOT / ".local/evidence-pages.json").read_text(encoding="utf8"))
DOC = Document()
FIGURE = 0


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8-sig"))


def paragraph(text="", style=None):
    return DOC.add_paragraph(text, style)


def heading(text, level=1):
    return DOC.add_heading(text, level)


def code(text):
    p = paragraph()
    p.paragraph_format.space_after = Pt(7)
    for line in text.splitlines():
        r = p.add_run(line + "\n")
        r.font.name = "Consolas"
        r.font.size = Pt(8.5)
    return p


def table(headers, rows, widths=None):
    result = DOC.add_table(rows=1, cols=len(headers))
    result.autofit = False
    if widths:
        for cell, width in zip(result.rows[0].cells, widths):
            cell.width = Inches(width)
    for cell, label in zip(result.rows[0].cells, headers):
        cell.text = str(label)
        shade = OxmlElement("w:shd")
        shade.set(qn("w:fill"), "E4EBF0")
        cell._tc.get_or_add_tcPr().append(shade)
        for run in cell.paragraphs[0].runs:
            run.bold = True
    repeat = OxmlElement("w:tblHeader")
    result.rows[0]._tr.get_or_add_trPr().append(repeat)
    for row in rows:
        cells = result.add_row().cells
        for n, (cell, value) in enumerate(zip(cells, row)):
            cell.text = str(value)
            if widths:
                cell.width = Inches(widths[n])
    for row in result.rows:
        for cell in row.cells:
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            properties = cell._tc.get_or_add_tcPr()
            margins = OxmlElement("w:tcMar")
            for side in ("top", "bottom", "left", "right"):
                item = OxmlElement("w:" + side)
                item.set(qn("w:w"), "95")
                item.set(qn("w:type"), "dxa")
                margins.append(item)
            properties.append(margins)
            for p in cell.paragraphs:
                p.paragraph_format.space_after = Pt(3)
                p.paragraph_format.space_before = Pt(3)
                for r in p.runs:
                    r.font.size = Pt(9)
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        border = OxmlElement("w:" + edge)
        border.set(qn("w:val"), "single")
        border.set(qn("w:sz"), "4")
        border.set(qn("w:color"), "D9D9D9")
        borders.append(border)
    result._tbl.tblPr.append(borders)
    paragraph()
    return result


def picture(path, caption, landscape=False):
    global FIGURE
    FIGURE += 1
    w, h = Image.open(path).size
    available_width = 9.3 if landscape else 6.72
    available_height = 5.9 if landscape else 7.9
    scale = min(available_width / w, available_height / h)
    p = paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.paragraph_format.space_after = Pt(3)
    run = p.add_run()
    run.add_picture(str(path), width=Inches(w * scale))
    # Give every image a useful accessible description.
    for node in run._r.findall(".//" + qn("wp:docPr")):
        node.set("descr", caption)
    p = paragraph(f"Figure {FIGURE}  {caption}", "Caption")
    p.paragraph_format.keep_with_next = False
    p.paragraph_format.space_after = Pt(10)


def evidence(family, explanation=None):
    matches = [p for p in PAGES if p.get("family", p["id"]) == family]
    if not matches:
        raise ValueError("Missing evidence: " + family)
    if explanation:
        paragraph(explanation)
    for entry in matches:
        name = next((s[2] for s in SERVICES if s[0] == entry["service"]), "Services 4 to 6")
        caption = f"Rita Abou Fares - {name} - {entry['requirement']} - {entry['operation']}"
        picture(SHOTS / (entry["id"] + ".png"), caption)


def coverage(data, module):
    rows = [value["summary"] for name, value in data["files"].items()
            if name.replace("\\", "/").startswith("app/services/" + module + "/")
            and not name.endswith("build.py")]
    lines = sum(r["covered_lines"] for r in rows)
    statements = sum(r["num_statements"] for r in rows)
    branches = sum(r.get("covered_branches", 0) for r in rows)
    total_branches = sum(r.get("num_branches", 0) for r in rows)
    return f"{100 * lines / statements:.1f}%", (f"{100 * branches / total_branches:.1f}%" if total_branches else "n/a")


def tests(module):
    node = ET.parse(ROOT / "app/services" / module / "target/tests.xml").getroot()
    suites = list(node) if node.tag == "testsuites" else [node]
    counts = {key: sum(int(s.attrib.get(key, 0)) for s in suites) for key in ["tests", "failures", "errors", "skipped"]}
    service = "audit" if module == "audit_logs" else module
    log = (RAW / f"{service}-make.txt").read_text(encoding="utf-8-sig")
    passed, subtests = re.findall(r"(\d+) passed(?:, (\d+) subtests passed)?", log)[-1]
    counts.update(passed=int(passed), subtests=int(subtests or 0))
    return counts


def orient(landscape):
    section = DOC.add_section(WD_SECTION_START.NEW_PAGE)
    section.orientation = WD_ORIENT.LANDSCAPE if landscape else WD_ORIENT.PORTRAIT
    section.page_width = Inches(11 if landscape else 8.5)
    section.page_height = Inches(8.5 if landscape else 11)
    section.left_margin = section.right_margin = Inches(0.72)
    section.top_margin = section.bottom_margin = Inches(0.64)


def main():
    OUT.mkdir(exist_ok=True)
    section = DOC.sections[0]
    section.page_width, section.page_height = Inches(8.5), Inches(11)
    section.top_margin = section.bottom_margin = Inches(0.68)
    section.left_margin = section.right_margin = Inches(0.72)
    for style in ["Normal", "Title", "Subtitle", "Heading 1", "Heading 2", "Heading 3", "Caption"]:
        font = DOC.styles[style].font
        font.name = "Arial"
        font.color.rgb = RGBColor(0, 0, 0)
    DOC.styles["Normal"].font.size = Pt(10.5)
    DOC.styles["Normal"].paragraph_format.space_after = Pt(7)
    DOC.styles["Normal"].paragraph_format.line_spacing = 1.08
    DOC.styles["Title"].font.size = Pt(25)
    for border in DOC.styles["Title"]._element.findall(".//" + qn("w:pBdr")):
        border.getparent().remove(border)
    DOC.styles["Heading 1"].font.size = Pt(17)
    DOC.styles["Heading 2"].font.size = Pt(13)
    DOC.styles["Heading 3"].font.size = Pt(11)
    DOC.styles["Caption"].font.size = Pt(9)
    DOC.styles["Caption"].font.italic = True
    DOC.core_properties.author = "Rita Abou Fares"
    DOC.core_properties.last_modified_by = "Rita Abou Fares"
    DOC.core_properties.title = "Sprint II Engineering Report Services 4 to 6"
    DOC.core_properties.subject = "EECE 435L Security Incident Detection and Response Management System"
    DOC.core_properties.created = datetime.now(timezone.utc)
    DOC.core_properties.comments = "Sprint II execution evidence for Services 4 to 6"

    paragraph("Security Incident Detection and Response Management System", "Title")
    paragraph("Sprint II Engineering Report", "Subtitle")
    paragraph("Rita Abou Fares  Services 4 to 6", "Subtitle")
    paragraph("EECE 435L Software Tools Lab\nAmerican University of Beirut\nFall 2026 to 2027\n30 November 2026")
    table(["Team member", "Sprint I service ownership"], [
        ["Tony Abi Haidar", "Users and Identity, Assets, Incidents"],
        ["Rita Abou Fares", "Threat Intelligence, Security Audit Logging, Security Reports"],
        ["Majd Aboul Hosn", "Vulnerabilities, Notifications, Playbooks"]], [1.8, 4.85])
    paragraph("This report documents my Sprint II changes and execution evidence for Services 4, 5 and 6. The implementation extends the existing project. The original Sprint I version remains recoverable through the sprint1-final tag.")
    paragraph("Repository  https://github.com/tonyabihaidar/EECE435L-TonyAbiHaidar-RitaAbouFares-MajdAboulHosn")
    paragraph("Delivery state  Local development and review. No Sprint II commits or tags were pushed during this work.")
    DOC.add_page_break()
    paragraph("Contents", "Title")
    p = paragraph()
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), 'TOC \\o "1-2" \\h \\z \\u')
    p._p.append(field)
    DOC.add_page_break()

    heading("Sprint II overview")
    paragraph("I added repeatable builds, automated tests, container deployment, profiling and consistent error handling to my existing services. My three professional enhancements are an external threat intelligence feed for Threat Intelligence, cross-service security analytics for Reports, and Prometheus monitoring and alerting for all three services.")
    paragraph("I first added the shared runtime changes assigned to me in the work split: a generic unexpected-error handler, environment-controlled host binding, development dependencies, and reusable isolated test fixtures. Other students' service implementations were retained. The Compose file supplied here is a runnable Rita integration fragment for Tony to combine into the team deployment.")
    paragraph("Execution used Python 3.12.1 on Windows 11, Docker Desktop with Linux containers, SQLite and an isolated Compose volume. Tests use temporary databases and injected transport boundaries. Live demonstrations use the real Identity, Assets, Incidents, Threats, Audit, Vulnerabilities and Reports APIs, with clearly identified demonstration records and a local mock feed.")
    paragraph("The figures include actual Postman desktop captures and clearly labelled execution-record views made from captured process outputs. Record views abbreviate the project path and may show excerpts; they do not imitate a terminal window or replace outputs with expected values. Source logs, JSON, profiles and generated files remain available locally. The mouse pointer is outside the saved Postman capture region.")
    table(["Requirement", "Evidence and result"], [
        ["1 Automated build", "PyBuilder and Make run from each existing service directory; packages and manifests generated"],
        ["2 Pytest", "161 tests passed and 181 subtests passed in the combined run; no failed or skipped tests"],
        ["3 Docker", "Three images built; services run on a bridge network with persistent data; stop and restart demonstrated"],
        ["4 Profiling", "Same 10000-record workload before and after; cProfile, line_profiler, memory_profiler and coverage"],
        ["5 HTTP errors", "400, 401, 403, 404, 500 and 503 executed for all three services"],
        ["6 Enhancements", "Threat feed, analytics, and three Prometheus alert types demonstrated"]], [1.5, 5.15])

    heading("1 Automated build with PyBuilder and Make")
    paragraph("Each service directory contains build.py and a Makefile. The descriptors declare the project name, version 2.0.0, Flask, python-dotenv and prometheus-client runtime dependencies, plus pytest and pytest-cov build dependencies. A shared build helper avoids maintaining copies of the application source.")
    table(["Target", "Purpose"], [["install", "Install the development requirements into the selected virtual environment"], ["build", "Compile the service and shared runtime Python files"], ["test", "Run the service tests and generate JUnit and coverage files"], ["clean", "Remove only the service's generated target directory"], ["package", "Build, test and generate a deployable archive plus SHA-256 file manifest"]], [1.0, 5.65])
    paragraph("PyBuilder is run with --no-venvs inside the already isolated project virtual environment. This avoids Windows path-length failures in nested PyBuilder environments. The source layout remains app/services rather than being copied into a new sprint2 folder. Build outputs are disposable target files.")
    for service, module, label, _, _ in SERVICES:
        heading(label, 2)
        code(f'Set-Location app/services/{module}\n& "$env:LOCALAPPDATA/Sprint2Tools/make/bin/make.exe" clean install build test package\n& ../../../.venv/Scripts/pyb.exe --no-venvs package')
        paragraph(f"The project is named security-{service}. Both build tools completed successfully from this directory. The archive includes the existing application runtime, SQL schemas, launcher, runtime requirements and documentation; it does not include the private environment file or demonstration database.")
        evidence(service + "-pyb")
        evidence(service + "-make")
        evidence(service + "-package", "The generated manifest records the service entrypoint, owner, version and hashes of the packaged files. The screenshot shows a labelled excerpt; the complete manifest is in the service target directory.")

    heading("2 Automated testing with Pytest")
    paragraph("I recovered the deleted Sprint I test files from Git history and added Sprint II regression tests. Fixtures create a separate temporary database and outbox for each test, a role-specific identity resolver and a captured audit sender. No automated test uses instance/security.db. The controlled boundaries make failures reproducible without depending on a live Identity server.")
    table(["Service", "Representative successful and unsuccessful cases"], [
        ["Threat Intelligence", "Canonical IP, domain and hash handling; duplicate indicators; invalid fields; role matrix; page boundaries; invalid feed records and timeout propagation"],
        ["Audit Logging", "Trusted ingestion and duplicate events; UTC date ranges; immutable-record trigger exceptions; missing users; preserved migration backups and indexes; disjoint filtered pages"],
        ["Reports", "Exact aggregation totals; zero-filled categories; inclusive time boundaries; denied roles; missing dependency; malformed upstream data; analytic trends and resolution duration"]], [1.55, 5.1])
    paragraph("The suites use pytest fixtures and pytest.raises, including SQLite integrity exceptions and ApiError assertions. Successful test responses are checked for both HTTP status and returned data. The combined run passed 161 tests plus 181 subtests, with zero failures, errors or skips. Individual service build runs also include shared runtime and monitoring checks, so their counts should not be added together.")
    current = load("evidence/raw/coverage.json")
    baseline = load("evidence/raw/baseline-coverage/coverage.json")
    rows = []
    for service, module, label, _, _ in SERVICES:
        count = tests(module)
        line, branch = coverage(load(f"app/services/{module}/target/coverage.json"), module)
        rows.append([label, count["passed"], count["subtests"], count["failures"] + count["errors"], count["skipped"], line, branch])
    table(["Service build run", "Tests", "Subtests", "Failed", "Skips", "Statements", "Branches"], rows, [1.8, .6, .7, .6, .6, 1.1, 1.1])
    paragraph("Tests and subtests are shown separately. Coverage in this table comes from each service build run; Section 4 uses the combined test run for its coverage comparison.")
    for service, module, label, _, _ in SERVICES:
        heading(label, 2)
        paragraph(f"The command is python scripts/service_build.py {service} test, invoked by make test and PyBuilder run_unit_tests. Files are tests.xml, coverage.json, coverage.xml and htmlcov/index.html under app/services/{module}/target.")
        evidence(service + "-tests")

    heading("3 Docker images containers and deployment")
    paragraph("Each Dockerfile uses Python 3.12 slim, locked runtime requirements and an unprivileged user with UID 10001. The application binds to 0.0.0.0 inside the container through BIND_HOST. Secrets are provided from the ignored .env.rita file. Host ports bind only to 127.0.0.1, leaving the original Sprint I ports available.")
    table(["Service", "Dockerfile", "Host to container port", "Persistent storage"], [[label, f"app/services/{module}/Dockerfile", f"{host} to {port}", "security-data mounted at /srv/security/instance"] for _, module, label, port, host in SERVICES], [1.35, 2.2, 1.1, 2.0])
    paragraph("compose.rita.yml supplies a bridge network, a shared SQLite volume and HTTP service names for dependencies. Its setup container initializes tables in order and seeds only an empty, explicitly enabled demonstration database. Existing records are retained. Reports uses APIs rather than querying another service's tables. The separate compose.rita-evidence.yml runs a demonstration wrapper for controlled errors; ordinary Dockerfiles launch run_service.py directly.")
    code("docker compose -f compose.rita.yml -f compose.rita-evidence.yml build\ndocker compose -f compose.rita.yml -f compose.rita-evidence.yml up -d\ndocker compose -f compose.rita.yml ps -a")
    for service, module, label, port, _ in SERVICES:
        heading(label, 2)
        paragraph("Dockerfile contents")
        code((ROOT / "app/services" / module / "Dockerfile").read_text())
        evidence(service + "-docker")
        evidence(service + "-restart", "The service was stopped, its exited state was observed, and it was started again. The recorded recovery request succeeded after the process returned.")
    evidence("network-storage", "The image list and mounted named volume show that service data is stored outside disposable container filesystems. Threat records matched before and after stop/start. A separate audit check also confirmed that the same log IDs and total remained after its restart.")

    heading("4 CPU line memory and coverage profiling")
    paragraph("The repeatable workload seeds 10000 records into a temporary SQLite database, warms up the service and measures seven unprofiled repetitions. Threats and Audit request page 1 with page_size=100 through the real Flask route. Reports validates and aggregates 10000 threat records using a fixture transport, which isolates service calculations from network latency. Every repetition asserts the expected result count and order.")
    paragraph("cProfile and line_profiler then run the same workload. memory_profiler.memory_usage samples resident memory at 0.001 seconds with one iteration. Profiling overhead is excluded from the seven wall-clock measurements. The baseline was captured before the service optimizations; its Git reference is recorded in each JSON file. Baseline coverage was also measured against a temporary archive of sprint1-final with recovered tests.")
    code("python scripts/profile_services.py --phase before\npython scripts/profile_services.py --phase after\npython -m coverage report")
    optimizations = {
        "threats": [("Bound SQL pagination", "Fetch 100 rows rather than materializing the complete collection before slicing"), ("Direct scalar serialization", "Avoid allocating an intermediate Threat dataclass for every public record"), ("Ordered search indexes", "Composite severity/date/id and type/date/id indexes support filtered ordered reads")],
        "audit": [("Bound SQL pagination", "Apply count, limit and offset in history, user history and search queries"), ("Direct scalar serialization", "Avoid dataclass asdict deep-copy work for immutable scalar log fields"), ("Ordered actor and action indexes", "Match frequent user/action filters with timestamp and id ordering")],
        "reports": [("Bounded timestamp memoization", "Reuse validated UTC parses during one request, with at most 2048 cached values"), ("Single selected time-window list", "Avoid retaining a second list of all parsed timestamp and record pairs"), ("Paired distributions", "Calculate two distributions in one traversal of validated records")],
    }
    for service, module, label, _, _ in SERVICES:
        heading(label, 2)
        table(["Optimization", "Justification"], optimizations[service], [1.9, 4.75])
        before, after = [load(f"evidence/raw/profiling/{service}-{phase}.json") for phase in ["before", "after"]]
        b_line, b_branch = coverage(baseline, module)
        a_line, a_branch = coverage(current, module)
        table(["Measurement", "Before", "After"], [
            ["Median workload runtime", f"{before['median_seconds'] * 1000:.3f} ms", f"{after['median_seconds'] * 1000:.3f} ms"],
            ["Sampled peak resident memory", f"{before['rss_peak_mib']:.3f} MiB", f"{after['rss_peak_mib']:.3f} MiB"],
            ["Sampled resident memory increase", f"{before['rss_delta_mib']:.3f} MiB", f"{after['rss_delta_mib']:.3f} MiB"],
            ["Statement coverage", b_line, a_line], ["Branch coverage", b_branch, a_branch]], [2.65, 2.0, 2.0])
        ratio = before["median_seconds"] / after["median_seconds"]
        detail = ("Timestamp parsing and collection validation dominate the Reports fixture. Repeated timestamps benefit from the bounded memoization." if service == "reports" else
                  "The baseline converts all 10000 records; the optimized list path converts only the requested 100. Separate query-plan output supports the ordered search indexes, while the main benchmark uses the list route.")
        paragraph(f"The median runtime ratio was {ratio:.2f} times for this workload. This is a combined before-and-after result; it does not isolate the contribution of each optimization. {detail} Resident memory sampling is coarse and depends on Python allocator reuse, so these results do not establish a general memory improvement.")
        evidence(service + "-cpu")
        evidence(service + "-lines", "Line profiling identifies the executed expensive lines. Line numbers differ after refactoring; the report compares the corresponding responsibilities rather than assuming identical line positions.")
        evidence(service + "-memory", "The screenshots retain the actual sampled memory values. A zero sampled increase means no increase was observed at this sampling interval; it is not proof of zero allocations.")
    evidence("query-plans", "The plans use all four new composite indexes without a temporary ordering B-tree. These are planner observations on disposable initialized schemas, not separate loaded-query timing measurements.")
    paragraph("Profiling limitations include a local synthetic workload, repeated fixture timestamps, seven timing repetitions, warm allocator state, fixture-only report transport and no concurrent production traffic. Source code and branch opportunities differ between the baseline and final version, so coverage percentages are reported with that context. Combined runtime coverage is 95% for statements and 89% for branches; the tool's combined score is 94%. Coverage excludes the build descriptors and measures the application runtime.")

    orient(True)
    heading("5 HTTP status codes and error handling")
    paragraph("All three services return a consistent JSON error object with status and message. Missing or invalid authentication is 401; an authenticated caller without the required role receives 403. Invalid input is 400, absent resources or routes are 404, unexpected exceptions are 500, and an unavailable dependency is 503. The 500 response contains only Internal server error, while the server log retains diagnostics.")
    paragraph("The following images show actual Postman desktop requests and responses. The controlled 500 uses the isolated demonstration wrapper, never a production fault route. For 503, the actual Identity container was stopped and later restarted. Postman's Newman runner additionally executed all 18 requests with 39 passing response assertions.")
    explanations = {400: "A malformed service-specific parameter is rejected before the operation runs.", 401: "The request has no bearer credential and is rejected as unauthenticated.", 403: "A valid Regular User session is authenticated, then rejected by the service role check.", 404: "The requested resource ID or report route does not exist.", 500: "A controlled exception in the separate demonstration wrapper exercises the generic server error handler without exposing its exception text.", 503: "Identity is stopped, so the service cannot validate the caller through its required dependency. The response explicitly reports unavailability."}
    for service, _, label, _, _ in SERVICES:
        for status in [400, 401, 403, 404, 500, 503]:
            DOC.add_page_break()
            if status == 400:
                heading(label, 2)
            heading("HTTP " + str(status), 3)
            paragraph(explanations[status])
            desktop = SHOTS / "postman" / f"{service}-http-{status}.png"
            if desktop.exists():
                picture(desktop, f"Rita Abou Fares - {label} - 5 HTTP error handling - Postman desktop request and HTTP {status} response", landscape=True)
            else:
                entry = next(p for p in PAGES if p.get("family", p["id"]) == f"{service}-http-{status}")
                picture(SHOTS / (entry["id"] + ".png"), f"Rita Abou Fares - {label} - 5 HTTP error handling - Postman Newman HTTP {status} execution record", landscape=True)
    orient(False)

    heading("6 Professional cybersecurity enhancements")
    heading("External threat intelligence feed", 2)
    paragraph("Owner  Rita Abou Fares. Target  Threat Intelligence. The new POST /RitaAbouFares/threats/feed/import endpoint imports from the operator-configured THREAT_FEED_URL. A local mock feed is used as the permitted external-feed equivalent. It returns inert reserved example indicators, not live malicious destinations.")
    paragraph("The importer retrieves at most 256 KiB and 1000 records, validates every record before the first write, normalizes IP/domain/hash values and severity, and attributes all imported records to the configured source. Callers cannot supply a URL. Redirects are rejected and credentials are not forwarded to the feed. Indicators are treated as text and are never visited or executed. Existing canonical indicators are counted as duplicates and retained.")
    for name, explanation in [
        ("feed-import-fresh", "A fresh execution imported three indicators from the mock source."),
        ("feed-normalized-records", "The returned records show a lowercase canonical domain, compressed IPv6 address and lowercase hash, with source attribution."),
        ("feed-duplicate", "Repeating the import reports duplicate indicators without inserting another copy."),
        ("feed-invalid", "Invalid external records return 502 before any import writes."),
        ("feed-timeout", "A feed delayed beyond HTTP_TIMEOUT returns 504."),
        ("feed-unavailable", "An upstream feed HTTP 503 is reported as a 502 upstream response failure; an unreachable dependency is separately mapped to 503.")]:
        evidence(name, explanation)
    paragraph("The feed is synchronous and imports are not one database transaction across an entire batch. Validation failures occur before writes, but a later storage or process failure may leave earlier valid inserts committed. Retry duplicate handling makes that state recoverable. Notifications remain disabled in the demonstration configuration.")

    heading("Security data analytics", 2)
    paragraph("Owner  Rita Abou Fares. Target  Security Reports. The new GET /RitaAbouFares/reports/analytics?days=7 endpoint is available to Administrators and Auditors. It reads the Incident, Asset and Vulnerability APIs with the caller's permissions. It returns a UTC daily incident trend, incident severity distribution, affected asset ranking, measured mean resolution duration, total vulnerabilities and unresolved critical vulnerabilities.")
    paragraph("The date window contains today and the preceding days minus one UTC dates. Empty dates and known severity categories are zero-filled. Mean resolution time is the sum of valid resolved durations divided by the number measured; it is null when no resolved record can be measured. Vulnerability counts describe the current authorized collection and are not filtered by the incident date window. Missing assets retain their ID with a null display name.")
    evidence("analytics-live", "The live fixture has three incidents affecting one asset, one critical vulnerability and one resolved incident lasting 3600 seconds. The returned values match these known source records. Invalid days, denied roles, malformed timestamps and unavailable dependencies are also covered by automated tests.")
    paragraph("The APIs are read sequentially and do not provide a distributed snapshot. Analytics therefore reports the data returned during that request. It fails explicitly on unavailable or invalid required sources rather than presenting invented zero totals.")

    heading("Prometheus monitoring and alerting", 2)
    paragraph("Owner  Rita Abou Fares. Targets  Threat Intelligence, Security Audit Logging and Security Reports. Each process exposes /metrics with a request counter and duration histogram. Labels use the service, fixed route template, method and response status. Tokens, request bodies and resource identifiers are excluded. Scrapes do not count themselves as application traffic.")
    table(["Alert", "Condition", "Demonstration"], [
        ["RitaServiceUnavailable", "up equals 0 for 10 seconds", "Stop all three service containers, observe firing, then restart"],
        ["RitaHighErrorRate", "One-minute 5xx rate divided by all requests exceeds 10% for 10 seconds", "Generate controlled failures in the evidence wrapper"],
        ["RitaHighLatency", "One-minute mean request duration exceeds 0.5 seconds for 10 seconds", "Apply 0.7-second controlled delay to real service requests"]], [1.65, 2.65, 2.35])
    for service, _, _, _, _ in SERVICES:
        evidence(service + "-metrics")
    for alert in ["RitaServiceUnavailable", "RitaHighErrorRate", "RitaHighLatency"]:
        evidence(alert, "The filtered Prometheus API response shows this alert firing for each of the three service labels. These are live rule evaluations, not unit-test-generated alert objects.")
    evidence("alerts-recovered", "promtool validates the rule file. After fault traffic stops and the one-minute windows expire, the alert list returns to a recovered state.")
    paragraph("The deployment retains Prometheus time-series data in a named volume. These rules expose firing states in Prometheus; no external notification receiver is configured. Thresholds are intentionally short for local demonstration and should be tuned before operational use. Flask's development server is used for the course demonstration rather than a production WSGI deployment.")

    heading("Lab 10 continuous integration execution")
    jenkins = load("evidence/raw/jenkins-result.json")
    if jenkins["result"] != "SUCCESS":
        raise ValueError("Jenkins evidence must show a completed successful build")
    paragraph(f"Jenkins job {jenkins['job']} build {jenkins['build']} completed successfully. Its stages are Local source snapshot, Setup, Lint, Test, Coverage, Security Scan, Package and Deploy, followed by JUnit publication and artifact archiving. The Test and Coverage stages each passed {jenkins['tests']} tests and {jenkins['subtests']} subtests. The final run has no Pytest warnings, failures, errors or skips.")
    paragraph(f"The existing Jenkins Windows account uses Python {jenkins['python']} in a separate virtual environment. Its measured coverage was {jenkins['coverage_percent']:.2f}%, above the 85% job threshold. This CI result is separate from the Python 3.12 profiling and coverage measurements in Section 4. The job result is available at {jenkins['url']}.")
    paragraph("The Jenkins account could not access the OneDrive checkout directly. I therefore prepared a local source archive with a commit reference and SHA-256 file manifest, then extracted it into the Jenkins account's normal workspace. The archive excludes private environment files, databases, Git credentials and generated reports. It is a disposable CI build snapshot outside the repository, not a duplicate Sprint II service tree. No GitHub push is needed for this local run.")
    paragraph("DEPLOY_LOCAL was enabled with DEPLOY_TARGET set to directory. The deployment verifies all package hashes, installs the actual runtime files under the Jenkins account and launches each installed service for a real HTTP /metrics smoke check on an ephemeral loopback port. All three checks returned 200. The smoke servers then stop while the installed files remain. The Docker deployment option is verified separately in Section 3.")
    for name, operation in [("stages", "successful stage history"), ("tests", "published 161 passing tests"), ("deploy", "installed service HTTP checks and final SUCCESS console output")]:
        picture(SHOTS / "jenkins" / f"build-5-{name}.png", f"Rita Abou Fares - Services 4 to 6 - Lab 10 continuous integration - Jenkins build 5 {operation}")
    evidence("jenkins-executed", "These excerpts come from the actual Jenkins console and observed build metadata. The complete console record remains available locally.")
    evidence("local-quality-stages", "The following figures record the separate local quality checks. Flake8 checks selected fatal syntax and name errors; Bandit checks medium and high severity findings and excludes generated build environments. SQL column names are allowlisted and values remain bound parameters; the narrow string-construction findings are documented.")
    paragraph("The first configuration attempts exposed a required node label and the OneDrive account boundary. Build 4 succeeded and exposed unclosed SQLite backup handles through Python 3.14 ResourceWarnings. I closed those handles and the migration tests' connections explicitly; build 5 confirms the corrected implementation without suppressing the warnings.")

    heading("Lab 11 installation packaging")
    paragraph("I adapted the lab's WiX MSI and dpkg-deb methods to packages for the actual three services. Every installer contains a service archive, manifest-checking launcher, README and user guide. MSI installs under the current user's LocalAppData; DEB installs under /opt/rita-security with a launcher in /usr/bin. No installer embeds credentials or starts a service automatically.")
    paragraph("The MSI build uses candle and light from WiX 3.14.1. Compiler and linker failures are checked; ICE validation is disabled for this portable build environment. DEB files are built with root ownership metadata and verified by dpkg-deb. Both formats were installed locally and the installed launcher verified every manifest hash. The packages are unsigned. Runtime API execution is demonstrated separately by the containers.")
    code('& ./deployment/Build-Packages.ps1 -WixBin "$env:LOCALAPPDATA/Sprint2Tools/wix" -Install')
    for service, _, label, _, _ in SERVICES:
        heading(label, 2)
        evidence(service + "-msi")
        evidence(service + "-deb")

    heading("Git history and preservation of Sprint I")
    paragraph("The remote sprint2 branch and sprint1-final tag already existed at the final Sprint I commit bbe35f0. I pulled sprint2 with a fast-forward-only pull before changing files. Shared foundations were committed on sprint2-rita-runtime. Service work was committed separately on sprint2-rita-threats, sprint2-rita-audit and sprint2-rita-reports, then integrated into the local sprint2 branch with merge commits.")
    paragraph("The history below is embedded directly in the report. The Sprint I screenshot comes from git log sprint1-final. The Sprint II screenshot is a local graph, including feature and integration commits. Because publication was not authorized, it is not presented as a GitHub Sprint II history screenshot. The course's remote-history screenshot remains a publication-phase item.")
    evidence("git-sprint1")
    evidence("git-local")

    heading("Limitations and lessons learned")
    paragraph("The work demonstrates Rita's three assigned services. Tony owns the final combined nine-service Compose file, and Majd owns team report assembly and Moodle submission. Those ownership boundaries remain in place. The supplied integration fragment and this report section can be incorporated into their shared artifacts.")
    paragraph("The principal technical limits are SQLite write contention under load, offset-pagination cost on very deep pages, a synchronous mock feed without batch atomicity, sequential cross-service analytics, coarse resident-memory sampling and demonstration alert thresholds. A later iteration could use cursor pagination, explicit feed transactions or job processing, production WSGI serving, authenticated monitoring access and an alert receiver.")
    paragraph("This local phase leaves the original Sprint I report untouched and keeps changes recoverable in Git. A remote push, real GitHub history captures and final team submission are still separate from the demonstrated local engineering work. Packaging verification confirms installed payload integrity; it does not replace initializing each service and configuring its dependencies.")

    heading("References")
    references = [
        "Final Project 2026 to 2027 Sprint II requirements and the supplied Sprint 2 Work Split",
        "EECE 435L Labs 6 to 11 supplied course handouts",
        "PyBuilder manual  https://pybuilder.io/documentation/manual",
        "Pytest fixtures  https://docs.pytest.org/en/stable/how-to/fixtures.html",
        "Flask error handling  https://flask.palletsprojects.com/en/stable/errorhandling/",
        "Docker Compose  https://docs.docker.com/compose/",
        "Python cProfile  https://docs.python.org/3/library/profile.html",
        "line_profiler  https://github.com/pyutils/line_profiler",
        "memory_profiler  https://github.com/pythonprofilers/memory_profiler",
        "Coverage.py  https://coverage.readthedocs.io/",
        "Prometheus alerting rules  https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/",
        "Prometheus Python client  https://prometheus.github.io/client_python/",
        "Postman Newman  https://learning.postman.com/docs/collections/using-newman-cli/command-line-integration-with-newman/",
        "Jenkins Pipeline  https://www.jenkins.io/doc/book/pipeline/",
        "WiX Toolset 3.14.1 release  https://github.com/wixtoolset/wix3/releases/tag/wix3141rtm",
        "Debian dpkg-deb  https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html",
    ]
    for ref in references:
        paragraph(ref)
    # Page numbering is useful for the generated contents and long evidence report.
    for section in [DOC.sections[0]]:
        footer = section.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fld = OxmlElement("w:fldSimple")
        fld.set(qn("w:instr"), "PAGE")
        footer._p.append(fld)
    path = OUT / "Sprint-II-Rita-Abou-Fares.docx"
    DOC.save(path)
    (OUT / "Group-and-Repository.txt").write_text("Tony Abi Haidar\nRita Abou Fares\nMajd Aboul Hosn\n\nhttps://github.com/tonyabihaidar/EECE435L-TonyAbiHaidar-RitaAbouFares-MajdAboulHosn\n", encoding="utf8")
    print(f"Created {path} with {FIGURE} embedded execution figures")


if __name__ == "__main__":
    main()

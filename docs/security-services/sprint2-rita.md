# Sprint II Rita Abou Fares

The existing Threat Intelligence, Security Audit Logging and Security Reports
services are extended in place. `sprint1-final` still identifies the original
Sprint I submission. All work in this checkout is local and unpublished.

## Branches and ownership

- `sprint2` integrates the completed local changes.
- `sprint2-rita-runtime` contains the original shared runtime foundations.
- `sprint2-rita-threats` contains the Threat Intelligence feature commits.
- `sprint2-rita-audit` contains the Audit Logging feature commits.
- `sprint2-rita-reports` contains the Reports and shared monitoring feature commits.

Tony owns the final nine-service Compose deployment. `compose.rita.yml` is a
runnable integration fragment for Rita's services and their existing dependencies.
`compose.rita-evidence.yml` is a separate disposable fault-demonstration override.
Majd retains responsibility for final team report assembly and Moodle submission.

## Build and test

Use Python 3.12 and install `requirements-dev.txt`, optionally constrained by
`requirements-sprint2-lock.txt`. From each existing service directory:

```powershell
& "$env:LOCALAPPDATA/Sprint2Tools/make/bin/make.exe" clean install build test package
& ../../../.venv/Scripts/pyb.exe --no-venvs package
```

The `--no-venvs` flag uses the already isolated project environment and avoids
nested Windows path limits. Make can be supplied independently; its executable
does not have to be in that example tools directory. Override `PYTHON` in Make
to select another environment. Build products are in each service's `target/`.

The full test suite runs with `python -m pytest`. Tests create temporary databases,
fake identities at the HTTP boundary, and isolated audit outboxes. Live evidence
uses an explicitly enabled demonstration database in a Docker named volume.

## Container demonstration

Copy `deployment/rita.env.example` to the ignored `.env.rita` and set different
random values for all three blank fields. Never commit that file. The setup
container seeds only when the database has no users; existing users are retained.

```powershell
docker compose -f compose.rita.yml -f compose.rita-evidence.yml build
docker compose -f compose.rita.yml -f compose.rita-evidence.yml up -d
python scripts/collect_live_evidence.py
python scripts/demonstrate_alerts.py
```

Host ports are 15000 for Identity and 15001/15002/15003 for Rita's services;
container ports remain 5000/5001/5002/5003. Prometheus is on 19090. All published
ports bind to loopback. Services use Docker DNS on a bridge network. SQLite data
and durable outboxes use `security-data`; Prometheus uses its own persistent volume.

The evidence wrapper is mounted from `scripts/demo_service.py`. It recognizes a
private demonstration control header to create a controlled exception or latency.
It is not used by the normal Dockerfile command. Omit the evidence override for
ordinary deployment. The local mock feed supports normal, invalid, delayed and
unavailable responses. Its example indicators are never visited or executed.

## Professional enhancements

`POST /RitaAbouFares/threats/feed/import` imports the configured feed for an
Administrator. It bounds payload size and record count, normalizes supported
indicators, attributes the source, rejects caller-supplied URLs, and retains
existing canonical indicators on retries. Batch validation precedes writes;
later storage failures can still leave a partial batch committed.

`GET /RitaAbouFares/reports/analytics?days=7` returns UTC incident trends, severity
counts, affected assets, measured resolution durations and current vulnerability
counts for Administrators and Auditors. Required dependency failures remain errors.
The reads are sequential rather than a distributed snapshot.

All three services expose `/metrics`. Labels contain route templates, not private
record IDs or bearer tokens. `monitoring/alerts.yml` defines service unavailability,
high error rate and high mean latency. Each rule fired for all three services in
the demonstration and subsequently recovered. There is no external alert receiver.

## Profiling

Run `python scripts/profile_services.py --phase before` before applying an
optimization and `--phase after` afterward. The supplied results use 10000 records,
seven timing repetitions, the same assertion-checked workload, cProfile,
line_profiler and memory_profiler. Do not rerun `before` against optimized code
and describe it as the original baseline. Memory sampling does not prove zero
allocations or a general reduction in peak memory. Reports uses a fixture transport
for the profiling workload; live API integration is demonstrated separately.

## Postman and report evidence

The credential-free collection is `postman/Rita-Sprint2.postman_collection.json`.
Set its three variables only in a private local environment. The helper
`scripts/run_postman_evidence.cjs` uses Postman's Newman runtime; the Newman module
is an authoring tool installed outside the service runtime. Desktop screenshots
of all six status codes are also embedded in the report. A real stopped Identity
container produces 503; the separate evidence wrapper produces controlled 500.

`scripts/prepare_report_evidence.py` reads real command outputs and JSON files.
`scripts/render_evidence.cjs` creates explicitly labelled execution-record views,
not simulated terminals or Postman interfaces. `scripts/build_rita_report.py`
embeds the images next to their explanations in the Word report. The native
desktop captures exclude the mouse pointer from the saved region.

Raw logs, measurements and screenshots remain local under `evidence/`. Private
sessions and authoring state remain under ignored `.local/`. The report contains
the relevant screenshots, including Git history; the evidence folder is not a
substitute for the embedded report figures.

## Jenkins and native installers

`Jenkinsfile.rita` follows Setup, Lint, Test, Coverage, Security Scan, Package and
optional local Deploy stages. Docker deployment uses the prepared Compose setup;
directory deployment installs verified archives and performs real HTTP smoke checks.
Local Jenkins job `Rita-Sprint2-Services` build 5 passed every stage on Python 3.14,
including 161 tests, 181 subtests, 93.47% coverage and all three deployed HTTP checks.
The local profiler and regular build evidence use Python 3.12.

The Jenkins Windows account cannot access the OneDrive checkout. To prepare a
credential-free CI snapshot for its ordinary workspace, use:

```powershell
.\.venv\Scripts\python.exe scripts/prepare_local_pipeline.py --deploy --snapshot-dir C:/Users/Public/RitaSprint2Build --python-command '"C:/Python314/python.exe"'
```

The generated `.local/Jenkinsfile.rita` is the inline job definition; `source.zip`
is a disposable CI build input outside the repository. No services are copied into
a separate Sprint II source folder. Test results and packages are archived by Jenkins.

`deployment/Build-Packages.ps1` prepares WiX MSI and Debian packages for the actual
services. The MSI is per-user, and the DEB installs under `/opt/rita-security`.
`--verify` checks the installed payload hashes without starting the API. The
packages are unsigned and require separately configured runtime dependencies and
service environment variables. Installation does not embed secrets or start a server.

No GitHub push or Moodle submission is performed by these tools. The GitHub Sprint
II history screenshot can only be added after an authorized publication step.

# Profiling and optimization – Users, Assets, Incidents (Tony Abi Haidar)

## How the measurements were taken

| Item | Value |
|---|---|
| Script | `scripts/profile_tony_services.py <service|all> --label <before|after> [--tools timing,cpu,line,memory]` |
| Baseline commit | `5246f40` (local tag `tony-profiling-baseline`) |
| Optimized commit | `ef6dd59` |
| Environment | Python 3.13.9, Windows 11 (AMD64, 12 CPUs), SQLite file database |
| Workload | Real Flask routes via the test client; fixed RNG seed 435; a fresh copy of the same seeded database for every run |
| Users workload | 500 users; 20 logins, 30 list calls, 300 profile reads, 50 updates |
| Assets workload | 2,000 assets; 30 list calls, 300 reads, 100 name searches, 100 filter searches, 50 updates (read cache **disabled** so the underlying code is measured) |
| Incidents workload | 500 incidents with 2,000 notes; 20 list calls, 300 reads, 50 creates, 100 notes, 50 status changes |
| Isolation | Identity/asset HTTP lookups replaced by in-process fakes; audit delivery off; `instance/security.db` never opened |
| Tools | `timing` (uninstrumented wall clock, 5 repeats after a warm-up), `cpu` (cProfile), `line` (line_profiler), `memory` (memory_profiler RSS + line-by-line, tracemalloc peak), coverage (`make coverage` / pytest-cov) |

`count` columns in the timing files are totals over the 5 repeats.

## Results

### 1. Incidents – listing loaded notes with one query per incident (N+1)

*Evidence before:* line_profiler showed `IncidentRepository.notes` called 10,400 times (once per incident per
list call) and the two note lines taking ~81 % of `_detail`; cProfile counted 11,790 `execute` calls.

*Change:* `notes_by_incident()` fetches all notes in one query and `list_all` groups them in Python
(commit `751b93f`). A test pins the list path at two SELECT statements regardless of the number of incidents.

| Measurement | Before | After | Change |
|---|---|---|---|
| `GET /incidents` mean (first run) | 95.3 ms | 31.1 ms | −67 % |
| `GET /incidents` mean (back-to-back re-run) | 100.7 ms | 34.7 ms | −66 % |
| SQL `execute` calls in the workload (cProfile) | 11,790 | 1,810 | −85 % |
| `IncidentRepository.notes` time (line_profiler) | 0.73 s | 0.07 s | only single-incident reads remain |
| tracemalloc peak of one `list_all` | 1,394.7 KiB | 1,705.2 KiB | +22 % (all notes are grouped before serialization) |

Operations that were not changed (`GET /incidents/<id>`, creates, notes) stayed within run-to-run variation.
Under cProfile the workload total did not fall (3.58 s → 3.72 s) because profiler overhead on Python calls
dominates; the remaining hotspot is `dataclasses.asdict` (372,600 recursive calls), the next candidate.

### 2. Assets – each row was converted through a dataclass and copied again

*Evidence before:* line_profiler put 100 % of `AssetService.all` in the comprehension calling `as_dict`
(82,850 calls); cProfile showed `Asset.from_row` + `to_dict` costing 0.59 s of the 0.66 s spent in `as_dict`.

*Change:* `as_dict` reads the model's fields straight from the row (commit `b6862f7`). Tests check the output is
identical to the dataclass conversion and that extra columns are still never exposed.

| Measurement | Before | After | Change |
|---|---|---|---|
| `GET /assets` mean (2,000 rows), paired round 1 | 21.9 ms | 15.9 ms | −28 % |
| `GET /assets` mean, paired round 2 | 20.5 ms | 13.6 ms | −34 % |
| `GET /assets/search?name` (~100 matches), rounds 1 / 2 | 3.23 / 3.04 ms | 2.93 / 2.86 ms | −6 % to −9 % |
| `as_dict` cumulative time (cProfile) | 0.659 s | 0.133 s | −80 % |
| Python function calls in the workload (cProfile) | 1,246,219 | 831,969 | −33 % |
| tracemalloc peak of one `all()` | 1,293.4 KiB | 1,476.0 KiB | +14 % (comprehension-built dicts are sized slightly larger) |

### 3. Users – each login committed twice

*Evidence before:* line_profiler showed `_issue_session` split between `create_session` and `record_login`, each
ending in its own synchronous `commit()` (~3.2 ms per commit in cProfile).

*Change:* `UserRepository.start_session` writes the session and `last_login_at` under one transaction (commit
`ef6dd59`); a failure rolls both back. A test traces the SQL and pins login at exactly one COMMIT.

| Measurement | Before | After | Change |
|---|---|---|---|
| Commits per login (SQL trace test) | 2 | 1 | −50 % |
| `_issue_session` time for 20 logins (line_profiler) | 197.1 ms (9.9 ms/login) | 166.0 ms (8.3 ms/login) | −16 % |
| `POST /login` mean, paired round 1 | 142.8 ms | 139.4 ms | −2.3 % |
| `POST /login` mean, paired round 2 | 143.6 ms | 142.5 ms | −0.8 % |

**No end-to-end improvement is claimed for login.** The 1–3 ms difference is within run-to-run variation: scrypt
password hashing takes ~125 ms, about 92 % of each login (cProfile: 2.50 s of 2.73 s for 20 logins). That cost is
deliberate brute-force protection and was not reduced. The change still halves disk commits on the login path
and makes the two writes atomic.

## Coverage (pytest-cov, `make coverage` in each service directory)

| Service | Tests | Coverage |
|---|---|---|
| Users & Identity | 111 passed, 1 skipped | 97 % |
| Assets | 69 passed, 1 skipped | 97 % |
| Incidents | 59 passed, 1 skipped | 97 % |

The skipped test in each suite needs the real services running (`LIVE_SERVICES=1`).

## Limitations

* Timings come from one Windows laptop and vary between sessions; the first baseline ran overnight while the
  machine was in a different state. Only paired, back-to-back runs are used for the claims above.
* Profilers distort absolute times (cProfile and line_profiler add per-call/per-line overhead), so they are used to
  locate hotspots and count calls, and uninstrumented timing is used for latency.
* Network calls to other services are faked, so real inter-service latency (and the audit outbox writes) is not
  included.
* memory_profiler's RSS sampling is too coarse to separate the before/after workloads (differences under 1 MiB);
  tracemalloc peaks are reported instead.
* Both speed-ups trade a little memory for time (Incidents +22 %, Assets +14 % peak for one list call).

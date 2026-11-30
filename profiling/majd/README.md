# Profiling and optimization — Services 7, 8, 9 (Majd Aboul Hosn)

## Environment and workload

| | |
|---|---|
| Machine | Windows 11, Python 3.13.18 (conda-forge env `C:\Users\aboul\.venvs\eece435l`) |
| Tools | cProfile/pstats, line_profiler 5, memory_profiler 0.61 + tracemalloc, pytest-cov 7 |
| Harness | `workloads.py` (data and requests), `profile_service.py` (runs every tool) |
| Command | `python profiling/majd/profile_service.py <service> <before\|after>` |
| Output | `results/before/` and `results/after/`: `_timing`, `_cprofile`, `_lines`, `_memory`, `_coverage` per service |

Each run builds the real service app on a fresh temporary SQLite database with
the same deterministic data. A local HTTP server stands in for Identity, so
every request validates its token over real HTTP, as in production. The same
request list is replayed through Flask's test client (5 timed runs, median
reported, after a 2-request warm-up). `instance/security.db` is never used.

| Service | Seed data | Requests |
|---|---|---|
| 7 Vulnerabilities | 20,000 vulnerabilities | 40 × `GET /vulnerabilities?page_size=100`, 40 × `GET /vulnerabilities/search?severity=Critical&page_size=100` |
| 8 Notifications | 20,000 notifications for the analyst + 5,000 for others | 40 × `GET /notifications/user/2?page_size=100`, 40 × `GET /notifications/search?status=Unread&page_size=100` |
| 9 Playbooks | 1 playbook, 300 actions, 3 history rows each | 30 × `GET /playbooks/1` |

## Results

| Service | Metric | Before | After | Change |
|---|---|---|---|---|
| 7 | median time per request | 150.1 ms | 22.2 ms | **6.8× faster** |
| 7 | function calls (whole workload) | 46.3 M | 0.69 M | −98.5 % |
| 7 | list operation alone: peak Python allocations | 21,593 KiB (99 % of the request) | 111 KiB | −99.5 % |
| 7 | whole request: tracemalloc peak | 21,844 KiB | 10,010 KiB | −54 % |
| 7 | process RSS peak during the workload | 86.9 MiB | 74.5 MiB | −12.4 MiB |
| 8 | median time per request | 193.0 ms | 22.8 ms | **8.5× faster** |
| 8 | function calls | 68.3 M | 0.36 M | −99.5 % |
| 8 | list operation alone: peak Python allocations | 17,013 KiB (97 % of the request) | 75 KiB | −99.6 % |
| 8 | whole request: tracemalloc peak | 17,462 KiB | 9,997 KiB | −43 % |
| 8 | process RSS peak during the workload | 83.9 MiB | 68.8 MiB | −15.1 MiB |
| 9 | median time per request | 52.8 ms | 28.3 ms | **1.9× faster** |
| 9 | SQL statements (30 requests) | 9,090 | 120 | 303 → 4 per request |
| 9 | detail operation alone: peak Python allocations | 650 KiB | 552 KiB | −15 % |
| 9 | whole request: tracemalloc peak | 9,972 KiB | 9,973 KiB | no change |
| 9 | process RSS peak during the workload | 55.8 MiB | 60.5 MiB | +4.7 MiB (noise, see limitations) |

Both columns were produced by the same `profile_service.py` on the same
machine: "before" from the baseline commit `b0a71d2` (checked out in a
temporary worktree), "after" from the optimized code. An earlier run of the
same harness gave 146.6 → 22.3, 190.1 → 21.2 and 51.8 → 22.8 ms, so expect a
few milliseconds of run-to-run variation.

**How memory was measured.** memory_profiler's `memory_usage` samples the
process RSS during the whole workload and during the key operation run on its
own. tracemalloc records peak Python allocations per request and for that
operation. Comparing the two identifies the memory-heavy step: before, the
list operation was 97–99 % of a request's allocations in Services 7 and 8.
RSS hardly moves for a single operation (+0.0 MiB), because CPython reuses
memory it has already obtained from the OS. tracemalloc is therefore the
precise measure, and RSS confirms the trend over the whole workload.
memory_profiler's line-by-line mode was tried and not used: with nested,
repeated calls and a server thread in the same process it reported impossible
increments such as −15 MiB on `clean = {}`.

Response size is identical before and after (2,145,120 / 1,780,080 / 5,733,900
bytes). `tests/majd/test_optimizations_equivalence.py` (32 tests) compares
the new and old code paths on the same data, and every item, order, total and
next link matches.

Coverage of each service package by its own suite (`*_coverage.txt`):
Service 7 100 % → 100 %, Service 8 100 % → 100 %, Service 9 98 % → 98 %
(the uncovered lines are defensive branches in the migration, the
recommendation fallbacks and repository race checks).

## The three optimizations

### 1. Service 7: paging inside SQLite

**Evidence (before).** cProfile: `VulnerabilityService.list_all` takes 20.4 of
21.1 s. Inside it, `public()` runs **1,000,000** times for 80 requests that
return only 8,000 records: `dataclasses.asdict` → `_asdict_inner` (12 M calls,
10.5 s) and `from_row` (5.0 s). line_profiler puts 100 % of `list_all`'s time on
`return [self.public(row) for row in self.repo.list_all(clean)]`; the SQL fetch
itself (`fetchall`, 1.6 s) is a small part.

**Cause.** The route converted every matching row, then `paginate()` sliced out 100.

**Change.** `VulnerabilityRepository.page()` runs `SELECT COUNT(*)` plus
`... ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, so only the page is read
and converted. `app/common/majd_paging.py` reproduces `paginate()`'s parameter
validation and response body exactly. The existing `(created_at, id)` index
serves the ORDER BY.

**After.** Per request, 100 conversions instead of 20,000 (or 5,000 for the
search): 150.1 → 22.2 ms, and the list operation's peak allocations drop from
21,593 KiB to 111 KiB. The dominant cost is now the token check (62 % of the
route wrapper in line_profiler).

### 2. Service 8: paging inside SQLite and shallow serialization

**Evidence (before).** Same pattern, larger: 1,700,000 `public()` calls; `asdict`
alone is 16.4 s of 29.3 s.

**Change.** The same database-side paging (`NotificationRepository.page()`).
`Notification.to_dict()` now returns `dict(self.__dict__)` instead of
`dataclasses.asdict()`. Every field is a `str`, `int` or `None`, so the result
is identical (tested) without the recursive deep copy.

**After.** 193.0 → 22.8 ms (8.5×); the operation's peak allocations drop from
17,013 KiB to 75 KiB. Remaining time is the token check plus two indexed queries.

### 3. Service 9: one history query per playbook

**Evidence (before).** cProfile: 9,090 `sqlite3.Connection.execute` calls for 30
requests, 303 per request: one `response_action_history` query per action
(`PlaybookRepository.history`, 9,000 calls). The N+1 pattern costs 1.1 of 1.7 s.

**Change.** `PlaybookRepository.histories(playbook_id)` loads the history of all
of the playbook's actions with one JOIN, ordered by `action_id, id`, and
`PlaybookService.get()` attaches each action's list. The single-action path
(`public_action`) is unchanged.

**After.** 4 statements per request; 52.8 → 28.3 ms (1.9×). Peak allocations of
the operation fall only 15 % (650 → 552 KiB), because the response still
contains the same 300 actions and 900 history rows.

## What remains, and a recommendation for the shared runtime

After the changes, all three services sit at about 22–28 ms and about 10 MB per
request. The remaining time and memory are the same in all three, so they are
not in Services 7–9:

```
plain urlopen to the identity stub            319 KiB
urllib.request.build_opener()               9,772 KiB   <- per call
full request, token checked over HTTP       9,948 KiB
same request, identity resolved in-process    164 KiB
```

`service_runtime.request_json` (shared code owned by Rita Abou Fares) calls
`build_opener(_NoRedirect())` for every outgoing request. On Windows that builds
an HTTPS handler and loads the system certificate store each time (cProfile:
`ssl.create_default_context` → `_load_windows_store_certs`, about 11 ms per
request). Building the opener once and reusing it would remove most of the
remaining ~10 MB and ~11 ms for every service in the system. This was not
changed here because it is shared code; it was reported to the team instead.

## Limitations

- The test client removes real network and WSGI-server overhead for the service
  under test; the token check does use real HTTP. Absolute numbers on another
  machine will differ, but the before/after ratio is what the comparison claims.
- Process RSS (memory_profiler, 10 ms sampling) includes the interpreter,
  imported modules and the stub server. It moves by several MiB between runs,
  so Service 9's +4.7 MiB is not a regression: its per-request tracemalloc peak
  is identical. tracemalloc is the reliable measure here.
- The workloads stress large tables on purpose. With a handful of rows the
  original code was already fast, and the gain is small.
- `pages` and `total` now come from `COUNT(*)`, a separate statement from the
  page query. Within one SQLite request that matches the old behaviour; a
  write landing between the two statements could make them differ by that
  write, which the old single query could not.

## Repeat run

`results/rerun/` holds the repeat run of the optimized code that was executed live for the report screenshots (Figure "live run of profile_service.py"); the before/after comparison above uses `results/before/` and `results/after/`.

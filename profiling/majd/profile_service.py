"""Profile one of Majd Aboul Hosn's services on its fixed workload (Sprint 2 requirement 4).

    python profiling/majd/profile_service.py <vulnerabilities|notifications|playbooks> <before|after>

Writes, under profiling/majd/results/<label>/:
    <service>_timing.txt      wall time of the whole workload (5 runs, median) and per request
    <service>_cprofile.txt    cProfile: top functions by cumulative and by own time
    <service>_lines.txt       line_profiler: time per line of the request path's key functions
    <service>_memory.txt      memory_profiler: process memory during the workload, line-by-line
                              memory of the key function, and tracemalloc peak per request
    <service>_coverage.txt    pytest-cov line coverage of the service package
"""
import cProfile
import io
import json
import pstats
import statistics
import subprocess
import sys
import time
import tracemalloc

from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results

from workloads import OUTPUT, ROOT, SERVICES, prepared, replay


def key_functions(service):
    """The functions on each workload's request path (whichever exist in this version)."""
    from app.common import service_runtime
    names = {'vulnerabilities': [('app.services.vulnerabilities.service', 'VulnerabilityService.list_all'),
                                 ('app.services.vulnerabilities.service', 'VulnerabilityService.page'),
                                 ('app.services.vulnerabilities.repository', 'VulnerabilityRepository.list_all'),
                                 ('app.services.vulnerabilities.repository', 'VulnerabilityRepository.page'),
                                 ('app.services.vulnerabilities.routes', 'list_vulnerabilities'),
                                 ('app.services.vulnerabilities.routes', 'search_vulnerabilities')],
             'notifications': [('app.services.notifications.service', 'NotificationService.by_user'),
                               ('app.services.notifications.service', 'NotificationService.search'),
                               ('app.services.notifications.service', 'NotificationService.page'),
                               ('app.services.notifications.repository', 'NotificationRepository.list_all'),
                               ('app.services.notifications.repository', 'NotificationRepository.page'),
                               ('app.common.majd_breaker', 'resolve_identity_through_breaker')],
             'playbooks': [('app.services.playbooks.service', 'PlaybookService.get'),
                           ('app.services.playbooks.service', 'PlaybookService.public_action'),
                           ('app.services.playbooks.repository', 'PlaybookRepository.history'),
                           ('app.services.playbooks.repository', 'PlaybookRepository.histories')]}[service]
    found = [service_runtime.paginate] if service != 'playbooks' else []
    for module_name, dotted in names:
        module = __import__(module_name, fromlist=['_'])
        target = module
        for part in dotted.split('.'):
            target = getattr(target, part, None)
            if target is None:
                break
        if target is not None:
            found.append(target)
    return found


def coverage_report(stdout):
    """The coverage table and the pass/fail summary from pytest-cov's terminal output."""
    start = stdout.find('tests coverage')
    start = stdout.rfind('\n', 0, start) + 1 if start != -1 else 0
    return stdout[start:]


def main(service, label):
    folder = OUTPUT / label
    folder.mkdir(parents=True, exist_ok=True)
    out = lambda name: folder / f'{service}_{name}.txt'  # noqa: E731

    with prepared(service) as (app, requests):
        replay(app, requests[:2])  # warm-up: imports, first connections
        # 1. wall time
        runs = []
        for _ in range(5):
            start = time.perf_counter()
            size = replay(app, requests)
            runs.append(time.perf_counter() - start)
        median = statistics.median(runs)
        timing = dict(service=service, label=label, requests=len(requests), runs_seconds=[round(r, 4) for r in runs],
                      median_seconds=round(median, 4), ms_per_request=round(median / len(requests) * 1000, 2),
                      response_bytes=size, python=sys.version.split()[0])
        out('timing').write_text(json.dumps(timing, indent=2) + '\n', encoding='utf-8')

        # 2. cProfile
        profiler = cProfile.Profile()
        profiler.runcall(replay, app, requests)
        text = io.StringIO()
        stats = pstats.Stats(profiler, stream=text).strip_dirs()
        text.write(f'cProfile of the {service} workload ({len(requests)} requests) - {label}\n\n')
        text.write('=== Top 25 by cumulative time ===\n')
        stats.sort_stats('cumulative').print_stats(25)
        text.write('\n=== Top 20 by own (total) time ===\n')
        stats.sort_stats('tottime').print_stats(20)
        out('cprofile').write_text(text.getvalue(), encoding='utf-8')

        # 3. line_profiler
        functions = key_functions(service)
        lines = LineProfiler(*functions)
        lines.runcall(replay, app, requests)
        text = io.StringIO()
        lines.print_stats(stream=text, output_unit=1e-3, stripzeros=True)
        out('lines').write_text(f'line_profiler ({len(requests)} requests) - {label}; times in ms\n'
                                + text.getvalue(), encoding='utf-8')

        # 4. memory
        baseline = memory_usage(-1, interval=0.01, timeout=0.2)
        samples = memory_usage((replay, (app, requests)), interval=0.01, include_children=False)
        tracemalloc.start()
        peaks = []
        for request in requests[:10]:
            tracemalloc.reset_peak()
            replay(app, [request])
            peaks.append(tracemalloc.get_traced_memory()[1])
        tracemalloc.stop()
        memory_lines = MemoryLineProfiler()
        for function in functions:
            memory_lines.add_function(function)
        with app.app_context():
            pass
        memory_lines.enable_by_count()
        try:
            replay(app, requests[:3])
        finally:
            memory_lines.disable_by_count()
        text = io.StringIO()
        show_results(memory_lines, stream=text, precision=2)
        summary = (f'memory_profiler / tracemalloc - {service} - {label}\n'
                   f'process RSS before workload: {max(baseline):.1f} MiB\n'
                   f'process RSS during workload: min {min(samples):.1f} MiB, peak {max(samples):.1f} MiB '
                   f'({len(samples)} samples, 10 ms interval)\n'
                   f'tracemalloc peak per request (first 10): {statistics.mean(peaks) / 1024:.0f} KiB average, '
                   f'{max(peaks) / 1024:.0f} KiB max\n\n'
                   '=== Line-by-line memory of the key functions (3 requests) ===\n')
        out('memory').write_text(summary + text.getvalue(), encoding='utf-8')

    # 5. coverage of the service package by its test suite
    result = subprocess.run([sys.executable, '-m', 'pytest', str(ROOT / 'tests' / 'majd' / service), '-q',
                             '-p', 'no:cacheprovider', f'--cov=app.services.{service}',
                             f'--cov-config={ROOT / "tests" / "majd" / ".coveragerc"}', '--cov-report=term-missing'],
                            cwd=ROOT, capture_output=True, text=True)
    out('coverage').write_text(f'pytest-cov - {service} - {label}\n' + coverage_report(result.stdout), encoding='utf-8')

    print(json.dumps(timing))
    print(f'tracemalloc peak per request: {statistics.mean(peaks) / 1024:.0f} KiB; RSS peak {max(samples):.1f} MiB')


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] not in SERVICES:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])

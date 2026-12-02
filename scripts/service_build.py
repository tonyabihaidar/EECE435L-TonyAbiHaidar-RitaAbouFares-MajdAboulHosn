"""Shared build tasks for the existing service directories, following Lab 6."""
import argparse
import compileall
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = {"threats": "threats", "audit": "audit_logs", "reports": "reports"}
TESTS = {
    "threats": ["test_threats.py", "test_threat_feed.py"],
    "audit": ["test_audit_logs.py", "test_audit_migrations.py", "test_audit_paging.py"],
    "reports": ["test_reports.py", "test_report_analytics.py"],
}


def execute(service, operation):
    module = MODULES[service]
    target = ROOT / "app/services" / module / "target"
    if operation == "install":
        subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(ROOT / "requirements-dev.txt")], check=True)
    elif operation == "test":
        target.mkdir(exist_ok=True)
        tests = [str(ROOT / "tests" / name) for name in TESTS[service] if (ROOT / "tests" / name).exists()]
        tests += [str(ROOT / "tests/test_sprint2_runtime.py"), str(ROOT / "tests/test_monitoring.py")]
        tests = [name for name in tests if Path(name).exists()]
        subprocess.run([sys.executable, "-m", "pytest", *tests, "-q", "--cov=app.services." + module,
                        "--cov-branch", "--cov-report=term-missing", "--cov-report=html:" + str(target / "htmlcov"),
                        "--cov-report=json:" + str(target / "coverage.json"),
                        "--cov-report=xml:" + str(target / "coverage.xml"),
                        "--junitxml=" + str(target / "tests.xml")], cwd=ROOT, check=True)
    elif operation == "build":
        if not compileall.compile_dir(str(ROOT / "app/services" / module), maxlevels=0, quiet=1):
            raise RuntimeError("Service compilation failed")
        if not compileall.compile_dir(str(ROOT / "app/common"), maxlevels=0, quiet=1):
            raise RuntimeError("Shared runtime compilation failed")
        print(f"Compiled {service} and shared runtime successfully")
    elif operation == "clean":
        # Resolve and constrain the only recursive deletion to this build's target.
        allowed = (ROOT / "app/services" / module).resolve()
        if target.resolve().parent != allowed or target.name != "target":
            raise RuntimeError("Unsafe build output directory")
        if target.exists():
            def remove_readonly(function, name, error):
                candidate = Path(name).resolve()
                if not candidate.is_relative_to(target.resolve()) or not isinstance(error, PermissionError):
                    raise error
                # OneDrive may mark generated directories read-only after syncing.
                os.chmod(candidate, stat.S_IWRITE | stat.S_IREAD)
                function(name)

            shutil.rmtree(target, onexc=remove_readonly)
        print(f"Cleaned {service} generated build output")
    elif operation == "package":
        target.mkdir(exist_ok=True)
        archive = target / f"security-{service}-2.0.0.zip"
        files = sorted(path for path in (ROOT / "app").rglob("*")
                       if path.is_file() and not {"__pycache__", "target", ".pybuilder"}.intersection(path.parts)
                       and path.suffix in {".py", ".sql"})
        files += [ROOT / name for name in ["run_service.py", "requirements.txt", "README.md", ".env.example"]]
        manifest = {"service": service, "version": "2.0.0", "owner": "Rita Abou Fares",
                    "entrypoint": f"python run_service.py {service}",
                    "files": {str(p.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}}
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in files:
                bundle.write(path, str(path.relative_to(ROOT)))
            bundle.writestr("manifest.json", json.dumps(manifest, indent=2))
        with zipfile.ZipFile(archive) as bundle:
            assert bundle.testzip() is None
        (target / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf8")
        print(f"Package created: {archive}\nFiles: {len(files)}\nSHA256: {hashlib.sha256(archive.read_bytes()).hexdigest()}")
    else:
        raise ValueError("Unknown build operation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=MODULES)
    parser.add_argument("operation", choices=["install", "build", "test", "clean", "package"])
    args = parser.parse_args()
    execute(args.service, args.operation)

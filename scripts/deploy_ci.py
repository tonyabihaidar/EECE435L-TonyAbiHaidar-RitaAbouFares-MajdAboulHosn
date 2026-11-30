"""Install verified service archives and smoke-test each deployed runtime over HTTP."""
import argparse
import hashlib
import importlib
import json
import subprocess
import sys
import threading
import zipfile
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
MODULES = {"threats": "threats", "audit": "audit_logs", "reports": "reports"}


def smoke(destination, service):
    # A fresh child process imports only the installed tree, not the source checkout.
    sys.path.insert(0, str(destination.resolve()))
    module = importlib.import_module("app.services." + MODULES[service])
    assert Path(module.__file__).resolve().is_relative_to(destination.resolve())
    from werkzeug.serving import make_server
    app = module.create_app()
    with make_server("127.0.0.1", 0, app) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/metrics"
            with urlopen(url, timeout=5) as response:
                assert response.status == 200
                assert b"# HELP" in response.read()
            print(f"{service}: installed runtime GET {url} -> 200", flush=True)
        finally:
            server.shutdown()
            worker.join(timeout=5)


def deploy(destination):
    for service, module in MODULES.items():
        archive = ROOT / "app/services" / module / f"target/security-{service}-2.0.0.zip"
        installed = (destination / service).resolve()
        installed.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            for name in bundle.namelist():
                if not (installed / name).resolve().is_relative_to(installed):
                    raise ValueError("Unsafe package path")
            for name, digest in manifest["files"].items():
                if hashlib.sha256(bundle.read(name)).hexdigest() != digest:
                    raise ValueError("Package integrity failed: " + name)
            bundle.extractall(installed)
        print(f"Installed {service} {manifest['version']}: {len(manifest['files'])} verified files at {installed}", flush=True)
        subprocess.run([sys.executable, str(Path(__file__).resolve()), "--smoke", service,
                        "--destination", str(installed)], cwd=installed, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=Path.home() / "RitaSecurityDeployments")
    parser.add_argument("--smoke", choices=MODULES)
    args = parser.parse_args()
    if args.smoke:
        smoke(args.destination, args.smoke)
    else:
        deploy(args.destination)

"""Installed service launcher and standard-library package integrity check."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--install-deps", action="store_true")
    args = parser.parse_args()
    archive = Path(__file__).with_name("payload.zip")
    with zipfile.ZipFile(archive) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        for name, digest in manifest["files"].items():
            if hashlib.sha256(bundle.read(name)).hexdigest() != digest:
                raise SystemExit("Package integrity failed: " + name)
        print(f"Verified {manifest['service']} {manifest['version']}: {len(manifest['files'])} files; owner {manifest['owner']}")
        if args.verify:
            return
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local/share"))
        destination = base / "RitaSecurityRuntime" / manifest["service"]
        destination.mkdir(parents=True, exist_ok=True)
        for name in bundle.namelist():
            resolved = (destination / name).resolve()
            if not resolved.is_relative_to(destination.resolve()):
                raise SystemExit("Unsafe archive path")
        bundle.extractall(destination)
    if args.install_deps:
        subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(destination / "requirements.txt")], check=True)
        return
    # Configuration and database locations must be provided by the operator.
    subprocess.run([sys.executable, "run_service.py", manifest["service"]], cwd=destination, check=True)


if __name__ == "__main__":
    main()

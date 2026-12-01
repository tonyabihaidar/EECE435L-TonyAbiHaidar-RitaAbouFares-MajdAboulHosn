"""Build and optionally install one Lab 11 service package inside Debian/WSL."""
import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=["threats", "audit", "reports"])
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--install", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rita-deb-") as temporary:
        work = Path(temporary) / "package"
        shutil.copytree(args.source, work)
        for folder, dirs, files in os.walk(work):
            Path(folder).chmod(0o755)
            for name in files:
                (Path(folder) / name).chmod(0o644)
        (work / "usr/bin" / ("rita-security-" + args.service)).chmod(0o755)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(work), str(args.output)], check=True)
    subprocess.run(["dpkg-deb", "--info", str(args.output)], check=True)
    subprocess.run(["dpkg-deb", "--contents", str(args.output)], check=True)
    if args.install:
        subprocess.run(["dpkg", "--install", str(args.output)], check=True)
        subprocess.run(["dpkg-query", "-W", "-f=${Package} ${Status} ${Version}\n", "rita-security-" + args.service], check=True)
        subprocess.run(["/usr/bin/rita-security-" + args.service, "--verify"], check=True)


if __name__ == "__main__":
    main()

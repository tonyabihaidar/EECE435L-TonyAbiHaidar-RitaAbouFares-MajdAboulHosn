"""Prepare an inline Jenkins job for the unpublished local checkout."""
import argparse
import shutil
import hashlib
import json
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy", action="store_true")
    parser.add_argument("--docker-host", default="")
    parser.add_argument("--snapshot-dir", type=Path)
    parser.add_argument("--python-command", default="py -3.12")
    args = parser.parse_args()
    pipeline = (ROOT / "Jenkinsfile.rita").read_text(encoding="utf8")
    if args.snapshot_dir:
        args.snapshot_dir.mkdir(parents=True, exist_ok=True)
        archive = args.snapshot_dir.resolve() / "source.zip"
        names = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
        roots = {"app", "tests", "scripts", "deployment", "monitoring"}
        root_files = {"run_service.py", "README.md", "Jenkinsfile.rita", ".coveragerc", ".dockerignore",
                      ".env.example", "compose.rita.yml", "compose.rita-evidence.yml"}
        selected = [name for name in names if name and (Path(name).parts[0] in roots or name in root_files or
                    name.startswith("requirements") and name.endswith(".txt"))]
        manifest = {"commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                    "files": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in selected}}
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for name in selected:
                bundle.write(ROOT / name, name)
            bundle.writestr("ci-source-manifest.json", json.dumps(manifest, indent=2))
        command = 'powershell -NoProfile -NonInteractive -Command "Expand-Archive -LiteralPath ' + "'" + archive.as_posix() + "'" + ' -DestinationPath . -Force"'
        command = command.replace("\\", "\\\\").replace("'", "\\'")
        bootstrap = "    stages {\n        stage('Local source snapshot') { steps { bat '" + command + "' } }"
        pipeline = pipeline.replace("    stages {", bootstrap, 1)
        pipeline = pipeline.replace("choices: ['docker', 'directory']", "choices: ['directory', 'docker']")
    else:
        workspace = ROOT.as_posix().replace("'", "\\'")
        pipeline = pipeline.replace("agent any", "agent { node { label ''; customWorkspace '" + workspace + "' } }", 1)
    pipeline = pipeline.replace("py -3.12", args.python_command.replace("'", "\\'"))
    if args.deploy:
        pipeline = pipeline.replace("defaultValue: false", "defaultValue: true", 1)
    if args.docker_host:
        if any(char in args.docker_host for char in "'\"\n\r"):
            raise ValueError("Invalid Docker endpoint")
        docker_exe = shutil.which("docker")
        if not docker_exe:
            raise RuntimeError("Docker CLI is not available")
        docker_dir = Path(docker_exe).parent.as_posix().replace("'", "\\'")
        environment = ("    environment {\n        DOCKER_HOST = '" + args.docker_host +
                       "'\n        PATH = \"" + docker_dir + ";${env.PATH}\"\n    }\n    options {")
        pipeline = pipeline.replace("    options {", environment, 1)
    output = ROOT / ".local/Jenkinsfile.rita"
    output.parent.mkdir(exist_ok=True)
    output.write_text(pipeline, encoding="utf8")
    print(output)


if __name__ == "__main__":
    main()

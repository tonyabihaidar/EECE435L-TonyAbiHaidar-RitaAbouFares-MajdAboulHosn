"""Prepare an inline Jenkins job for the unpublished local checkout."""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy", action="store_true")
    parser.add_argument("--docker-host", default="")
    args = parser.parse_args()
    pipeline = (ROOT / "Jenkinsfile.rita").read_text(encoding="utf8")
    workspace = ROOT.as_posix().replace("'", "\\'")
    pipeline = pipeline.replace("agent any", "agent { node { customWorkspace '" + workspace + "' } }", 1)
    if args.deploy:
        pipeline = pipeline.replace("defaultValue: false", "defaultValue: true", 1)
    if args.docker_host:
        if any(char in args.docker_host for char in "'\"\n\r"):
            raise ValueError("Invalid Docker endpoint")
        pipeline = pipeline.replace("    options {", "    environment { DOCKER_HOST = '" + args.docker_host + "' }\n    options {", 1)
    output = ROOT / ".local/Jenkinsfile.rita"
    output.parent.mkdir(exist_ok=True)
    output.write_text(pipeline, encoding="utf8")
    print(output)


if __name__ == "__main__":
    main()

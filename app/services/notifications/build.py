"""PyBuilder configuration for Service 8 (Notification and Alert Management) - Majd Aboul Hosn.

Run from this directory (see the Makefile):  pyb --no-venvs
The service imports the shared runtime (app.common, app.database), so the build
first stages exactly the files this service needs into ``build_src/``, then
runs the service's pytest suite, packages the staged code as a wheel and a
source archive, and copies both into ``dist/`` next to this file.

Windows without long-path support cannot package inside a deep OneDrive folder,
so PyBuilder's working directory moves to ``~/.pyb-build/<service>`` when this
path is long. Set PYB_TARGET to choose another location.
"""
import os
from pathlib import Path
import shutil

from pybuilder.core import Author, depends, init, task, use_plugin

use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("pypi:pybuilder_pytest")
use_plugin("python.distutils")

SERVICE = "notifications"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARED_FILES = ["app/__init__.py", "app/common/__init__.py", "app/common/errors.py",
                "app/common/service_runtime.py", "app/common/notification_delivery.py",
                "app/common/majd_errors.py", "app/common/majd_health.py",
                "app/common/majd_breaker.py", "app/common/majd_paging.py",
                "app/database/__init__.py", "app/database/connection.py", "app/services/__init__.py"]

name = "majd-notifications-service"
version = "2.0.0"
summary = "Service 8: Notification and Alert Management REST API (EECE 435L Sprint 2)"
description = "Per-user security notifications, read tracking and trusted event ingestion with duplicate protection."
authors = [Author("Majd Aboul Hosn", "majd.ahosn@gmail.com")]
url = "https://github.com/tonyabihaidar/EECE435L-TonyAbiHaidar-RitaAbouFares-MajdAboulHosn"
license = "Proprietary (course project)"
default_task = ["clean", "collect_dist"]


def build_target():
    """PyBuilder's working directory: ./target, or a short path for deep Windows folders."""
    if os.environ.get("PYB_TARGET"):
        return Path(os.environ["PYB_TARGET"])
    if os.name == "nt" and len(str(HERE)) > 100:
        return Path.home() / ".pyb-build" / SERVICE
    return HERE / "target"


def stage_sources(target):
    """Copy the shared runtime and this service's package into ``target``."""
    shutil.rmtree(target, ignore_errors=True)
    for relative in SHARED_FILES:
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, destination)
    package = target / "app" / "services" / SERVICE
    package.mkdir(parents=True)
    for source in (ROOT / "app" / "services" / SERVICE).glob("*"):
        if source.suffix in {".py", ".sql"} and source.name != "build.py":
            shutil.copy2(source, package / source.name)


@init
def initialize(project):
    stage_sources(HERE / "build_src")
    project.set_property("dir_source_main_python", "build_src")
    project.set_property("dir_source_main_scripts", "build_src/no-scripts")
    project.set_property("dir_source_pytest_python", "../../../tests/majd/" + SERVICE)
    project.set_property("pytest_extra_args", ["-q", "-p", "no:cacheprovider"])
    # PyBuilder joins this to the project folder, so pass it relative with forward slashes.
    target = build_target()
    target.mkdir(parents=True, exist_ok=True)
    project.set_property("dir_target", os.path.relpath(target, HERE).replace(os.sep, "/"))
    project.set_property("dir_dist", "$dir_target/dist")
    project.set_property("distutils_commands", ["sdist", "bdist_wheel"])
    project.set_property("distutils_readme_description", False)

    project.depends_on("Flask", ">=3.1,<4")
    project.depends_on("python-dotenv", ">=1,<2")
    project.build_depends_on("pytest", ">=8")
    project.build_depends_on("pytest-cov")
    project.include_file("app.services." + SERVICE, "schema.sql")


@task(description="Copy the built wheel and source archive into ./dist")
@depends("publish")
def collect_dist(project, logger):
    built = Path(project.expand_path("$dir_dist")) / "dist"
    output = HERE / "dist"
    shutil.rmtree(output, ignore_errors=True)
    output.mkdir()
    for artifact in sorted(built.glob("*.whl")) + sorted(built.glob("*.tar.gz")):
        shutil.copy2(artifact, output / artifact.name)
        logger.info("Packaged %s (%d bytes)", "dist/" + artifact.name, artifact.stat().st_size)

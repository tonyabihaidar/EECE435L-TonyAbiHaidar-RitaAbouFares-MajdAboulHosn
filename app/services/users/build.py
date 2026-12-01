"""PyBuilder configuration for the Users & Identity service (Sprint 2).

Run from this directory (``app/services/users``)::

    pyb                     # default: clean + publish (tests, package, sdist/wheel)
    pyb run_unit_tests      # pytest suite with coverage reports
    pyb install_dependencies

The service lives inside the shared ``app`` package, so at start-up the build
stages only the modules this service imports into PyBuilder's standard
``src/main/python`` layout. The distribution therefore contains the assets
service plus the shared runtime it needs, and nothing from other services.
"""
import shutil
import subprocess
import sys
from pathlib import Path

from pybuilder.core import Author, init, task, use_plugin
from pybuilder.errors import BuildFailedException

use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("python.distutils")

name = "tony-users-identity-service"
version = "2.0.0"
summary = "Users & Identity REST service (port 5000) of the security incident response backend"
description = ("Flask identity service exposing /TonyAbiHaidar/users: registration, login with bearer "
               "sessions, TOTP multi-factor authentication, rate limiting and profile management. "
               "It also hosts the identity endpoints the other eight services validate tokens with.")
authors = [Author("Tony Abi Haidar", "")]
url = "https://github.com/tonyabihaidar/EECE435L-TonyAbiHaidar-RitaAbouFares-MajdAboulHosn"
license = "EECE 435L coursework"
default_task = ["clean", "publish"]

SERVICE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SERVICE_DIR.parents[2]
STAGING = SERVICE_DIR / "src" / "main" / "python"
# Exactly the modules the users process imports (see app/__init__.py and app/common/identity_integration.py).
SOURCES = [
    "app/__init__.py",
    "app/common/__init__.py",
    "app/common/errors.py",
    "app/common/service_runtime.py",
    "app/common/notification_delivery.py",
    "app/common/tony_errors.py",
    "app/database/__init__.py",
    "app/database/connection.py",
    "app/database/schema.sql",
    "app/services/__init__.py",
    "app/common/auth.py",
    "app/common/identity_integration.py",
    "app/common/majd_identity_integration.py",
    "app/services/users/__init__.py",
    "app/services/users/mfa.py",
    "app/services/users/models.py",
    "app/services/users/rate_limit.py",
    "app/services/users/repository.py",
    "app/services/users/routes.py",
    "app/services/users/service.py",
]


def stage_sources(logger=None):
    """Copy the service's modules into src/main/python (regenerated every build)."""
    shutil.rmtree(STAGING, ignore_errors=True)
    for relative in SOURCES:
        target = STAGING / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / relative, target)
    if logger:
        logger.info("Staged %d files into %s", len(SOURCES), STAGING.relative_to(SERVICE_DIR))


@init
def initialize(project, logger):
    project.depends_on("Flask", ">=3.1,<4")
    project.depends_on("python-dotenv", ">=1,<2")
    project.depends_on("pyotp", ">=2.9,<3")
    project.build_depends_on("pytest", ">=8,<10")
    project.build_depends_on("pytest-cov", ">=6,<8")

    project.set_property("dir_source_main_python", "src/main/python")
    project.set_property("dir_source_unittest_python", "tests")
    project.include_file("app.database", "schema.sql")
    project.set_property("distutils_classifiers", [
        "Programming Language :: Python :: 3.13",
        "Framework :: Flask",
        "Operating System :: OS Independent",
    ])
    stage_sources(logger)


@task
def run_unit_tests(project, logger):
    """Run the pytest suite (temp databases only) and write JUnit + coverage reports."""
    reports = Path(project.expand_path("$dir_reports"))
    reports.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, "-m", "pytest", "-q",
               "--junitxml", str(reports / "pytest-junit.xml"),
               "--cov=app.services.users", "--cov=app.common.tony_errors", "--cov-report=term",
               "--cov-report", "xml:" + str(reports / "coverage.xml"),
               "--cov-report", "html:" + str(reports / "coverage-html")]
    logger.info("Running: %s", " ".join(command[1:]))
    result = subprocess.run(command, cwd=SERVICE_DIR)
    if result.returncode != 0:
        raise BuildFailedException("pytest reported failures (exit code %d)" % result.returncode)

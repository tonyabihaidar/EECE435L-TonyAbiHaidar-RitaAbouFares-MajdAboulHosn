"""Lab 6 build descriptor for Rita Abou Fares Threat Intelligence."""
from pathlib import Path
import sys
from pybuilder.core import use_plugin, init, task, depends

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from scripts.service_build import execute

use_plugin("python.core")
name = "security-threats"
version = "2.0.0"
default_task = "package"

@init
def initialize(project):
    project.set_property("dir_source_main_python", str(ROOT / "app/services/threats"))
    project.set_property("dir_target", "target")
    project.depends_on("Flask", ">=3.1,<4")
    project.depends_on("python-dotenv", ">=1,<2")
    project.depends_on("prometheus-client", ">=0.21,<1")
    project.build_depends_on("pytest")
    project.build_depends_on("pytest-cov")

@task
def run_unit_tests():
    execute("threats", "test")

@task
def build():
    execute("threats", "build")

@task
@depends("build", "run_unit_tests")
def package():
    execute("threats", "package")

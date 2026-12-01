# Makefile - Incident Management service (Sprint 2, Tony Abi Haidar)
#
# Run from this directory:  make <target>
# Every recipe calls Python, so the same file works with GNU make on Windows
# (cmd.exe/PowerShell) and on Linux (Docker). Override the interpreter with
#   make test PYTHON=python3
SERVICE := incidents
PORT    := 5008
PYB      = "$(PYTHON)" -c "import sys; from pybuilder.cli import main; sys.exit(main())"

# The repo's venv when present, otherwise "python" on PATH. The path is always
# quoted in recipes, which lets both cmd.exe and sh accept the forward slashes.
VENV_PY := $(firstword $(wildcard ../../../venv/Scripts/python.exe ../../../venv/bin/python))
PYTHON ?= $(if $(VENV_PY),$(VENV_PY),python)

.DEFAULT_GOAL := help
.PHONY: help install build test coverage package clean run

help:  ## List the targets
	@"$(PYTHON)" -c "print('make install | build | test | coverage | package | clean | run   (service: $(SERVICE), port $(PORT))')"

install:  ## Install runtime and development dependencies (Flask, pyotp, pytest, PyBuilder, profilers)
	"$(PYTHON)" -m pip install -r ../../../requirements-dev.txt

build:  ## Full PyBuilder lifecycle: clean, stage sources, run pytest, package, build sdist + wheel
	$(PYB) clean publish

test:  ## Run the pytest suite only (temporary databases, no other service needed)
	"$(PYTHON)" -m pytest

coverage:  ## Run pytest with line coverage for this service (terminal + htmlcov/)
	"$(PYTHON)" -m pytest --cov=app.services.$(SERVICE) --cov=app.common.tony_errors --cov-report=term-missing --cov-report=html:htmlcov

package:  ## Build only the distributions (sdist + wheel) in target/dist, skipping tests
	$(PYB) publish -x run_unit_tests
	"$(PYTHON)" -c "import pathlib; [print('built:', p) for p in sorted(pathlib.Path('target/dist').rglob('dist/*')) if p.is_file()]"

clean:  ## Remove build output, staged sources, caches and coverage data
	"$(PYTHON)" -c "import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('target', 'src', 'htmlcov', '.pytest_cache')]; [shutil.rmtree(p, ignore_errors=True) for p in list(pathlib.Path('.').rglob('__pycache__'))]; pathlib.Path('.coverage').unlink(missing_ok=True); print('cleaned $(SERVICE)')"

run:  ## Start the service locally on its port (reads ../../../.env)
	"$(PYTHON)" ../../../run_service.py incidents

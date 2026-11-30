# Makefile for Service 8 - Notification and Alert Management (Majd Aboul Hosn)
#
# Run every target from this directory, with the project's Python environment
# on PATH (or pass PYTHON=... and PYB=...). Example:
#     make install
#     make test
#     make package
#
# The recipes call only python, pyb and docker, so they work the same from
# PowerShell, cmd and a Unix shell.

SERVICE     := notifications
TITLE       := Service 8 - Notification and Alert Management
PORT        := 5005
ROOT        := ../../..
TESTS       := $(ROOT)/tests/majd/$(SERVICE)
IMAGE       := majd/$(SERVICE)-service:2.0
PYTHON      ?= python
PYB         ?= pyb

.DEFAULT_GOAL := help
.PHONY: help install test coverage build package run clean

help:            ## List the available targets
	@echo $(TITLE)
	@echo   make install   - install runtime, test and build dependencies
	@echo   make test      - run this service's pytest suite
	@echo   make coverage  - run the suite with line coverage, HTML report in coverage_html/
	@echo   make build     - PyBuilder: stage sources and run the unit tests
	@echo   make package   - PyBuilder: full build, wheel and source archive in dist/
	@echo   make run       - start the service on port $(PORT)
	@echo   make clean     - delete generated build, dist and coverage files

install:         ## Runtime pins plus pytest, coverage and PyBuilder
	$(PYTHON) -m pip install -r $(ROOT)/requirements-lock.txt pytest-cov pybuilder pybuilder-pytest

test:            ## Unit, API and real-HTTP tests; temporary databases only
	$(PYTHON) -m pytest $(TESTS) -v -p no:cacheprovider

coverage:        ## Line coverage of this service's package
	$(PYTHON) -m pytest $(TESTS) -q -p no:cacheprovider --cov=app.services.$(SERVICE) --cov-config=$(TESTS)/../.coveragerc --cov-report=term-missing --cov-report=html:coverage_html

build:           ## Stage the service's sources and run its tests through PyBuilder
	$(PYB) --no-venvs clean run_unit_tests

package:         ## Full PyBuilder build: tests, wheel and sdist copied to dist/
	$(PYB) --no-venvs

run:             ## Start this service alone (needs Identity and a configured .env)
	$(PYTHON) $(ROOT)/run_service.py $(SERVICE) --port $(PORT)

clean:           ## Remove everything the other targets generate
	$(PYTHON) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('build_src', 'dist', 'target', 'coverage_html')]; import os; os.path.exists('.coverage') and os.remove('.coverage')"

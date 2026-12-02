# Invoke from this service directory. Override PYTHON to choose a venv.
REPO := ../../..
ifeq ($(OS),Windows_NT)
PYTHON ?= $(REPO)/.venv/Scripts/python.exe
else
PYTHON ?= $(REPO)/.venv/bin/python
endif
.PHONY: install build test clean package
install:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" reports install
build:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" reports build
test:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" reports test
clean:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" reports clean
package: build test
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" reports package

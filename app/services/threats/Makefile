# Invoke from this service directory. Override PYTHON to choose a venv.
REPO := ../../..
ifeq ($(OS),Windows_NT)
PYTHON ?= $(REPO)/.venv/Scripts/python.exe
else
PYTHON ?= $(REPO)/.venv/bin/python
endif
.PHONY: install build test clean package
install:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" threats install
build:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" threats build
test:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" threats test
clean:
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" threats clean
package: build test
	"$(PYTHON)" "$(REPO)/scripts/service_build.py" threats package

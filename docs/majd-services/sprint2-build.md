# Sprint 2 build automation — Services 7, 8, 9 (Majd Aboul Hosn)

Each service directory has its own PyBuilder `build.py` and `Makefile`:

| Service | Directory | Port | Package |
|---|---|---|---|
| 7 Vulnerabilities | `app/services/vulnerabilities` | 5004 | `majd-vulnerabilities-service` 2.0.0 |
| 8 Notifications | `app/services/notifications` | 5005 | `majd-notifications-service` 2.0.0 |
| 9 Playbooks | `app/services/playbooks` | 5006 | `majd-playbooks-service` 2.0.0 |

## Build environment (Windows)

Windows long-path support is off on the development machine and the project
lives in a deep OneDrive folder, so PyBuilder cannot be installed into a
virtual environment inside the repository. The build tools live in a
short-path environment instead, which also provides GNU Make:

```powershell
conda create -y -p C:\Users\aboul\.venvs\eece435l --override-channels -c conda-forge python=3.13 make
$env:PATH = "C:\Users\aboul\.venvs\eece435l;C:\Users\aboul\.venvs\eece435l\Scripts;C:\Users\aboul\.venvs\eece435l\Library\bin;" + $env:PATH
cd app\services\vulnerabilities
make install
```

## Makefile targets

| Target | Command it runs | Purpose |
|---|---|---|
| `help` (default) | — | Lists the targets |
| `install` | `pip install -r requirements-lock.txt pytest-cov pybuilder pybuilder-pytest` | Runtime pins plus test and build tools |
| `test` | `pytest tests/majd/<service> -v` | The service's unit, API and real-HTTP tests (temporary databases only) |
| `coverage` | `pytest ... --cov=app.services.<service>` | Line coverage in the terminal and as HTML in `coverage_html/` |
| `build` | `pyb --no-venvs clean run_unit_tests` | Stages the sources and runs the tests through PyBuilder |
| `package` | `pyb --no-venvs` | Full build: tests, then a wheel and a source archive copied to `dist/` |
| `run` | `python run_service.py <service> --port <port>` | Starts the service alone |
| `clean` | Python `shutil.rmtree` | Deletes `build_src/`, `dist/`, `target/`, `coverage_html/`, `.coverage` |

Recipes call only `python`, `pyb` and `docker`, so they behave the same from
PowerShell, cmd and a Unix shell.

## What `build.py` does

1. **Metadata**: name, version 2.0.0, summary, description, author, URL.
2. **Dependencies**: runtime `Flask>=3.1,<4` and `python-dotenv>=1,<2`;
   build-time `pytest>=8` and `pytest-cov`.
3. **Staging**: the service imports the shared runtime, so `stage_sources()`
   copies exactly the shared files it needs (`app/common/errors.py`,
   `service_runtime.py`, `notification_delivery.py`, `app/database/connection.py`
   and package `__init__` files) plus the service's own `.py` and `.sql` files
   into `build_src/`. Teammates' services are not packaged.
4. **Tests**: the `pybuilder_pytest` plugin runs `tests/majd/<service>`; a
   failing test stops the build.
5. **Packaging**: the `python.distutils` plugin builds a wheel and an sdist,
   including the service's `schema.sql` as package data.
6. **`collect_dist`**: a custom task that copies both archives into `dist/`
   next to the service.

`--no-venvs` reuses the active environment (as in Lab 6) instead of creating
nested environments, whose paths exceed the Windows limit here. For the same
reason PyBuilder's working directory moves to `~/.pyb-build/<service>` when the
service path is longer than 100 characters; `PYB_TARGET` overrides it.

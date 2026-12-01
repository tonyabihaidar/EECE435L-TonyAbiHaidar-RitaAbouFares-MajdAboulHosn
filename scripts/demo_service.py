"""Isolated fault-injection wrapper used ONLY by compose.rita-evidence.yml.

Production Dockerfiles use run_service.py, which has no fault controls.
"""
import hmac
import os
import sys
import time
from importlib import import_module
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from flask import request


name = sys.argv[1]
module = "audit_logs" if name == "audit" else name
app = import_module("app.services." + module).create_app()


@app.before_request
def controlled_failure():
    fault = request.headers.get("X-Demo-Fault", "")
    if not fault:
        return
    expected = os.environ.get("DEMO_CONTROL_TOKEN", "")
    supplied = request.headers.get("X-Demo-Control", "")
    if not expected or not hmac.compare_digest(expected, supplied):
        return
    if fault == "500":
        raise RuntimeError("Controlled demonstration exception")
    if fault == "slow":
        time.sleep(0.7)


app.run(host="0.0.0.0", port={"threats": 5001, "audit": 5002, "reports": 5003}[name], threaded=True)

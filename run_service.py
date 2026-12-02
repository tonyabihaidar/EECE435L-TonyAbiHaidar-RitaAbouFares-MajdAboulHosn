"""Launch one independent local service; read configuration from .env/env."""
import argparse
import os
from importlib import import_module


def main():
    ports = {"identity": 5000, "threats": 5001, "audit": 5002, "reports": 5003, "vulnerabilities": 5004, "notifications": 5005, "playbooks": 5006, "assets": 5007, "incidents": 5008}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=ports)
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    module = {"identity": "app", "threats": "app.services.threats",
              "audit": "app.services.audit_logs", "reports": "app.services.reports", "vulnerabilities": "app.services.vulnerabilities", "notifications": "app.services.notifications", "playbooks": "app.services.playbooks", "assets": "app.services.assets", "incidents": "app.services.incidents"}[args.service]
    app = import_module(module).create_app()
    app.run(host=os.getenv("BIND_HOST", "127.0.0.1"), port=args.port or ports[args.service], debug=False, threaded=True)


if __name__ == "__main__":
    main()

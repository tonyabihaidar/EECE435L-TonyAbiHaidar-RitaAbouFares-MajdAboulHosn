"""Prepare credential-free Postman requests for the six error distinctions."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICES = {"threats": (15001, "/RitaAbouFares/threats"),
            "audit": (15002, "/RitaAbouFares/logs"),
            "reports": (15003, "/RitaAbouFares/reports/analytics")}


def main():
    folders = []
    for service, (port, path) in SERVICES.items():
        requests = []
        for status in (400, 401, 403, 404, 500, 503):
            url = f"http://127.0.0.1:{port}" + path
            if status == 400:
                url += ("/search?severity=Urgent" if service == "threats" else
                        "/search?user_id=invalid" if service == "audit" else "?days=0")
            if status == 404:
                url = url + "/999999" if service != "reports" else f"http://127.0.0.1:{port}/RitaAbouFares/reports/missing"
            request = {"method": "GET", "url": url, "header": [], "auth": {"type": "noauth"}}
            if status != 401:
                request["auth"] = {"type": "bearer", "bearer": [{"key": "token", "type": "string",
                    "value": "{{regular_token}}" if status == 403 else "{{admin_token}}"}]}
            if status == 500:
                request["header"] = [{"key": "X-Demo-Fault", "value": "500"},
                                     {"key": "X-Demo-Control", "value": "{{demo_control}}"}]
            tests = [f'pm.test("Expected HTTP {status}", function () {{ pm.response.to.have.status({status}); }});',
                     'pm.test("Consistent JSON error body", function () { const body=pm.response.json(); pm.expect(body.status).to.eql("error"); pm.expect(body.message).to.be.a("string"); });']
            if status == 500:
                tests.append('pm.test("Generic error message", function () { pm.expect(pm.response.json().message).to.eql("Internal server error"); });')
            requests.append({"name": service + " HTTP " + str(status), "request": request,
                             "event": [{"listen": "test", "script": {"type": "text/javascript", "exec": tests}}]})
        folders += [{"name": service + " available", "item": requests[:-1]},
                    {"name": service + " dependency outage", "item": requests[-1:]}]
    collection = {"info": {"name": "Rita Abou Fares Sprint II HTTP evidence",
                           "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"}, "item": folders}
    (ROOT / "postman/Rita-Sprint2.postman_collection.json").write_text(json.dumps(collection, indent=2), encoding="utf8")
    environment = {"name": "Rita Sprint II local demonstration", "values": [
        {"key": key, "value": "", "enabled": True} for key in ("admin_token", "regular_token", "demo_control")]}
    (ROOT / "postman/Rita-Sprint2.postman_environment.example.json").write_text(json.dumps(environment, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()

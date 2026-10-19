"""Seed the fixtures that postman/IncidentServiceAPI.json expects on a fresh database.

Run after create-admin and with identity (5000), assets (5007) and incidents (5008) running:
    python scripts/seed_incident_fixtures.py --admin-password <admin password> --password <test password>
Creates users 2-6, asset 1, incidents 1-4 (1, 3, 4 assigned to analyst 3) and closes incident 3.
"""
import argparse
import json
import urllib.request

P = "/TonyAbiHaidar"


def call(method, url, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    if token:
        request.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read() or b"{}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin", default="admin")
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--password", required=True, help="password given to the seeded test users")
    parser.add_argument("--identity", default="http://127.0.0.1:5000")
    parser.add_argument("--assets", default="http://127.0.0.1:5007")
    parser.add_argument("--incidents", default="http://127.0.0.1:5008")
    args = parser.parse_args()
    users = args.identity + P + "/users"
    admin = call("POST", users + "/login", body={"identifier": args.admin, "password": args.admin_password})["access_token"]
    for username, role in [("johnsmith", "Regular User"), ("secuanna", "Security Analyst"), ("audilama", "Auditor"),
                           ("other_emp", "Regular User"), ("other_analyst", "Security Analyst")]:
        call("POST", users + "/register", admin, {"full_name": username, "username": username, "email": username + "@example.com",
                                                 "password": args.password, "department": "IT", "role": role})
    call("POST", args.assets + P + "/assets", admin, {"name": "Seed-1", "asset_type": "Server", "ip_address": "10.9.9.9",
         "operating_system": "Linux", "department": "IT", "owner_id": 2, "location": "Beirut", "criticality": "High", "status": "Active"})
    incidents = args.incidents + P + "/incidents"
    for _ in range(4):
        call("POST", incidents, admin, {"title": "Seed incident", "description": "seeded", "category": "Phishing",
                                        "severity": "High", "reporter_id": 2, "asset_id": 1})
    for number in (1, 3, 4):
        call("PUT", f"{incidents}/{number}/assign", admin, {"analyst_id": 3})
    analyst = call("POST", users + "/login", body={"identifier": "secuanna", "password": args.password})["access_token"]
    for status in ("Under Investigation", "Mitigated", "Resolved", "Closed"):
        call("PUT", f"{incidents}/3/status", analyst, {"status": status})
    print("Fixtures created")


if __name__ == "__main__":
    main()

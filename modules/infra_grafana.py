# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_grafana.py — NEW FILE. Grafana checks.
import urllib.parse
import json
import base64
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_grafana",
    "category": "web",
    "description": "Grafana — default creds, dashboards, users, plugins",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USER": "admin",
    "PASSWORD": "admin",
}
REQUIRED = ["TARGET"]

PATHS = [
    ("/api/health", "health"),
    ("/api/admin/users", "users (auth)"),
    ("/api/org", "org info"),
    ("/api/dashboards/home", "home dashboard"),
    ("/api/search", "search"),
    ("/api/org/users", "org users"),
    ("/api/datasources", "datasources"),
    ("/api/plugins", "plugins"),
    ("/api/alert-notifications", "alerts"),
    ("/metrics", "metrics"),
    ("/login", "login"),
    ("/api/login", "api login"),
]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    user = options.get("USER", "admin")
    password = options.get("PASSWORD", "admin")

    client = get_client(findings.workspace if findings else "default")
    module("GRAFANA CHECK")
    info(f"Target: {target}")

    # detect Grafana
    r0 = client.get(target, timeout=10)
    if not r0.ok:
        err(f"cannot reach: {r0.error}")
        return
    low = (r0.body or "").lower()
    if "grafana" not in low:
        info("target doesn't appear to be Grafana")
        return
    info("Grafana confirmed")

    # version from health
    divider()
    r = client.get(target + "/api/health", timeout=8)
    if r.ok:
        try:
            v = json.loads(r.body)
            info(f"version: {v.get('version', '?')}")
            info(f"database: {v.get('database', '?')}")
        except Exception:
            pass

    divider()
    info("testing default credentials...")
    creds = base64.b64encode(f"{user}:{password}".encode()).decode()
    r = client.get(target + "/api/user", headers={"Authorization": f"Basic {creds}"}, timeout=8)
    if r.ok and r.status == 200:
        found(f"DEFAULT CREDENTIALS WORK: {user}:{password}")
        if findings:
            findings.add_cred(user, password, target, service="grafana")
        try:
            user_data = json.loads(r.body)
            info(f"logged in as: {user_data.get('email', user_data.get('login', '?'))}")
        except Exception:
            pass
    else:
        info(f"default creds {user}:{password} rejected (status {r.status if r.ok else 'err'})")

    # Test anonymous endpoints
    divider()
    info("checking anonymous access to endpoints:")
    for path, desc in PATHS:
        try:
            r = client.get(target + path, timeout=6)
            if r.ok:
                if r.status == 200:
                    found(f"  {path}  ({desc})")
                    if findings and "datasources" in path or "org" in path or "users" in path:
                        findings.add_vuln({
                            "type": "grafana_unauth",
                            "url": target + path,
                            "detail": f"{desc} without auth",
                        }, severity="HIGH")
                elif r.status == 401:
                    info(f"  {path}: 401 auth")
        except Exception:
            pass

    # anon org list check
    divider()
    info("testing anonymous org listing...")
    r = client.get(target + "/api/org", timeout=8)
    if r.ok and r.status == 200:
        found("anonymous access to /api/org")
        try:
            print(f"  {json.dumps(json.loads(r.body), indent=2)[:300]}")
        except Exception:
            pass

    divider()
    success("Grafana check complete")

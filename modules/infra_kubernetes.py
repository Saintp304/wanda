# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_kubernetes.py — NEW FILE. Kubernetes API check.
import urllib.request
import urllib.error
import json
import urllib.parse
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_kubernetes",
    "category": "web",
    "description": "Kubernetes API — unauthenticated access, version, pods",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "RPORT": "6443",
    "TOKEN": "",
    "USE_TLS": "auto",
}
REQUIRED = ["TARGET"]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        host = target.split(":")[0].split("/")[0]
        port = options.get("RPORT", "6443")
        base = "https://" + host + ":" + port
    else:
        base = target
        if options.get("USE_TLS", "auto").lower() == "yes" and base.startswith("http://"):
            base = "https://" + base[7:]

    client = get_client(findings.workspace if findings else "default")
    module("KUBERNETES API CHECK")
    info(f"Target: {base}")

    # 1. version endpoint — sometimes exposed without auth
    info("testing /version")
    r = client.get(base + "/version", timeout=8, allow_insecure=True)
    if not r.ok:
        err(f"cannot reach: {r.error}")
        info("note: Kubernetes API uses HTTPS — may need to trust cert")
        return

    if r.status == 200 and '"major"' in (r.body or ""):
        try:
            v = json.loads(r.body)
            found(f"KUBERNETES API ACCESSIBLE — version {v.get('gitVersion', '?')}")
            if findings:
                findings.add_vuln({
                    "type": "kubernetes_api_exposed",
                    "url": base,
                    "detail": f"version {v.get('gitVersion', '?')}",
                }, severity="HIGH")
        except Exception:
            found(f"Kubernetes API responded (200)")
    elif r.status == 401:
        info("API requires auth (good) — version still reveals Kubernetes")
    elif r.status == 403:
        warn("403 — auth required but API is exposed")
    else:
        info(f"status: {r.status}")

    # 2. Try unauthenticated endpoints
    divider()
    info("testing unauthenticated paths...")
    unauth_paths = [
        "/api",
        "/apis",
        "/api/v1",
        "/api/v1/namespaces",
        "/api/v1/pods",
        "/api/v1/nodes",
        "/healthz",
        "/metrics",
    ]

    auth_headers = {}
    token = options.get("TOKEN", "").strip()
    if token:
        auth_headers["Authorization"] = f"Bearer {token}"
        info(f"using TOKEN")

    for path in unauth_paths:
        try:
            r = client.get(base + path, headers=auth_headers, timeout=6, allow_insecure=True)
            if r.ok and r.status == 200:
                found(f"ACCESSIBLE: {base}{path}")
                if findings:
                    findings.add_vuln({
                        "type": "kubernetes_unauth",
                        "url": base + path,
                        "detail": f"unauthenticated access to {path}",
                    }, severity="CRITICAL")
                if path == "/api/v1/namespaces" or path == "/api/v1/pods":
                    try:
                        data = json.loads(r.body)
                        items = data.get("items", [])
                        info(f"  {len(items)} item(s) returned")
                        for item in items[:5]:
                            name = item.get("metadata", {}).get("name", "?")
                            print(f"    {C.CYAN}{name}{C.RESET}")
                    except Exception:
                        pass
        except Exception:
            pass

    # 3. Anonymous dashboard check
    divider()
    info("testing dashboard...")
    for path in ["/", "/dashboard/", "/api/v1/namespaces/kubernetes-dashboard"]:
        try:
            r = client.get(base + path, headers=auth_headers, timeout=6, allow_insecure=True)
            if r.ok:
                info(f"  {path}: {r.status}")
                if r.status == 200 and "dashboard" in (r.body or "").lower():
                    found(f"KUBERNETES DASHBOARD at {base}{path}")
                    if findings:
                        findings.add_vuln({
                            "type": "kubernetes_dashboard",
                            "url": base + path,
                            "detail": "dashboard accessible",
                        }, severity="HIGH")
        except Exception:
            pass

    divider()
    success("Kubernetes check complete")

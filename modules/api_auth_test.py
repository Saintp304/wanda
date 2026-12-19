# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_auth_test.py — NEW FILE. Per-endpoint auth testing.
import urllib.parse
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_auth_test",
    "category": "web",
    "description": "Per-endpoint auth — test endpoints with/without auth",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "ENDPOINTS": "",       # comma-separated
    "TOKEN": "",          # optional auth token
    "TOKEN_HEADER": "Authorization",
    "TOKEN_PREFIX": "Bearer ",
}
REQUIRED = ["TARGET"]


def _test_endpoint(client, base, path, headers):
    url = base + (path if path.startswith("/") else "/" + path)
    try:
        r = client.get(url, headers=headers, timeout=10)
        return r.status if r.ok else None, len(r.body or "") if r.ok else 0
    except Exception:
        return None, 0


def run(options, findings=None):
    base = options["TARGET"].strip().rstrip("/")
    if not base.startswith("http"):
        base = "http://" + base
    endpoints_opt = options.get("ENDPOINTS", "").strip()
    token = options.get("TOKEN", "").strip()
    token_header = options.get("TOKEN_HEADER", "Authorization")
    token_prefix = options.get("TOKEN_PREFIX", "Bearer ")

    client = get_client(findings.workspace if findings else "default")
    module("PER-ENDPOINT AUTH TEST")
    info(f"Base: {base}")

    if not endpoints_opt:
        info("no ENDPOINTS provided — trying common paths")
        endpoints = [
            "/api/users", "/api/user", "/api/profile", "/api/admin",
            "/api/config", "/api/settings", "/api/internal",
            "/api/export", "/api/import", "/api/logs",
            "/api/me", "/api/account",
        ]
    else:
        endpoints = [e.strip() for e in endpoints_opt.split(",") if e.strip()]

    info(f"testing {len(endpoints)} endpoint(s)")

    # auth headers
    auth_headers = {}
    if token:
        auth_headers[token_header] = token_prefix + token

    divider()
    info(f"{'ENDPOINT':40} {'NO AUTH':15} {'WITH AUTH':15}")
    divider()

    for path in endpoints[:30]:
        status_no, size_no = _test_endpoint(client, base, path, {})
        status_yes, size_yes = _test_endpoint(client, base, path, auth_headers)

        # Interesting patterns:
        # - no auth = 200 → exposed without auth
        # - no auth = 401, with auth = 200 → proper auth
        # - no auth = 401, with auth = 401 → token invalid
        no_auth_str = str(status_no) if status_no else "err"
        with_auth_str = str(status_yes) if status_yes else "err"

        flag = ""
        if status_no == 200:
            flag = f"{C.RED}[EXPOSED]{C.RESET}"
            if findings:
                findings.add_vuln({
                    "type": "api_unauthenticated",
                    "url": base + path,
                    "detail": f"{path} accessible without auth",
                }, severity="HIGH")
        elif status_no == 401 and status_yes == 200:
            flag = f"{C.GREEN}[auth works]{C.RESET}"
        elif status_no in (403, 401) and status_yes in (403, 401):
            flag = f"{C.DIM}[auth required]{C.RESET}"

        print(f"  {path:40} {no_auth_str:15} {with_auth_str:15} {flag}")

    divider()
    success("per-endpoint auth test complete")

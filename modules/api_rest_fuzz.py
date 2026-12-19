# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_rest_fuzz.py — NEW FILE. REST endpoint fuzzing.
import urllib.parse
import json
import time
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_rest_fuzz",
    "category": "web",
    "description": "REST API fuzzing — endpoints, methods, payloads",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "WORDLIST": "",         # custom endpoint list
    "METHODS": "GET,POST,PUT,DELETE,PATCH",
    "DELAY": "0.3",
    "HIDE_404": "yes",
}
REQUIRED = ["TARGET"]

# Common API endpoint paths
ENDPOINTS = [
    "api", "api/v1", "api/v2", "api/v3", "api/v4",
    "api/users", "api/user", "api/profile", "api/account",
    "api/login", "api/logout", "api/register", "api/signup",
    "api/auth", "api/auth/login", "api/auth/register", "api/auth/logout",
    "api/admin", "api/admin/users", "api/admin/config", "api/admin/settings",
    "api/data", "api/db", "api/backup", "api/export", "api/import",
    "api/health", "api/healthz", "api/status", "api/info", "api/version",
    "api/docs", "api/swagger", "api/openapi", "api/swagger.json", "api/openapi.json",
    "api/graphql", "api/query", "api/search",
    "api/config", "api/settings", "api/env", "api/secrets",
    "api/files", "api/uploads", "api/download", "api/media",
    "api/order", "api/orders", "api/cart", "api/checkout", "api/payment",
    "api/product", "api/products", "api/category", "api/categories",
    "api/message", "api/messages", "api/notifications",
    "api/todo", "api/todos", "api/task", "api/tasks",
    "api/post", "api/posts", "api/article", "api/articles",
    "api/comment", "api/comments", "api/reply", "api/replies",
    "api/session", "api/sessions", "api/token", "api/tokens", "api/refresh",
    "api/me", "api/current_user", "api/whoami",
    "api/internal", "api/private", "api/debug", "api/test",
    "v1/users", "v1/login", "v1/status", "v2/users",
    "rest/users", "rest/login",
    "graphql", "graphiql", "query",
    "users", "user", "profile", "login", "register",
    "admin", "admin/users", "admin/config",
    "health", "status", "version", "ping",
]


def _test_method(client, url, method, findings):
    try:
        if method == "GET":
            r = client.get(url, timeout=10)
        elif method == "POST":
            r = client.post(url, json_body={})
        elif method == "PUT":
            r = client.put(url, json_body={})
        elif method == "DELETE":
            r = client.request("DELETE", url, timeout=10)
        elif method == "PATCH":
            r = client.request("PATCH", url, timeout=10)
        else:
            return None
        if not r.ok:
            return None
        return {"method": method, "status": r.status, "body": r.body or "", "size": len(r.body or "")}
    except Exception:
        return None


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    methods = [m.strip().upper() for m in options.get("METHODS", "").split(",") if m.strip()]
    hide_404 = options.get("HIDE_404", "yes").lower() == "yes"
    delay = float(options.get("DELAY", "0.3"))

    client = get_client(findings.workspace if findings else "default")
    module("REST API FUZZING")
    info(f"Target: {target}")
    info(f"Methods: {', '.join(methods)}")
    info(f"Endpoints: {len(ENDPOINTS)}")

    # baseline — what does 404 look like?
    divider()
    info("establishing 404 baseline...")
    r0 = client.get(target + "/api/this-endpoint-never-exists-wanda-test")
    base_404_status = r0.status if r0.ok else 404
    base_404_size = len(r0.body or "") if r0.ok else 0
    info(f"404 baseline: status={base_404_status} size={base_404_size}")

    divider()
    info("fuzzing...")

    hits = 0
    for endpoint in ENDPOINTS:
        url = f"{target}/{endpoint.lstrip('/')}"
        # try each method
        for method in methods:
            res = _test_method(client, url, method, findings)
            if not res:
                continue
            status = res["status"]
            size = res["size"]

            # skip obvious misses
            if hide_404 and status == 404:
                continue
            if status == 404 and size <= base_404_size + 50:
                continue

            # interesting statuses
            if status in (200, 201, 202, 204, 400, 401, 403, 405, 500):
                # only show meaningful responses
                if status in (200, 201, 204):
                    found(f"{method:6} {endpoint} → {status} ({size}B)")
                    hits += 1
                    if findings:
                        findings.add_url(url)
                        findings.add_vuln({
                            "type": "api_endpoint",
                            "url": url,
                            "detail": f"{method} {status} — {size}B",
                        }, severity="INFO")
                    break  # found working method, stop trying others
                elif status == 401:
                    info(f"{method:6} {endpoint} → 401 (auth required)")
                    if findings:
                        findings.add_path(target, f"/{endpoint}")
                    break
                elif status == 403:
                    info(f"{method:6} {endpoint} → 403 (forbidden)")
                    if findings:
                        findings.add_path(target, f"/{endpoint}")
                    break
                elif status == 405:
                    info(f"{method:6} {endpoint} → 405 (method not allowed)")
                elif status == 500:
                    warn(f"{method:6} {endpoint} → 500 (server error)")
                    if findings:
                        findings.add_vuln({
                            "type": "api_server_error",
                            "url": url,
                            "detail": f"{method} returned 500 — possible bug",
                        }, severity="LOW")
        time.sleep(delay)

    divider()
    success(f"REST fuzzing complete — {hits} endpoint(s) found")

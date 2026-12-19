# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_swagger_fuzz.py — NEW FILE. Swagger-based API fuzzing.
import urllib.parse
import json
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_swagger_fuzz",
    "category": "web",
    "description": "Swagger/OpenAPI discovery + endpoint fuzzing",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "AUTO_DISCOVER": "yes",
    "METHODS": "GET,POST",
    "DELAY": "0.3",
}
REQUIRED = ["TARGET"]

SWAGGER_PATHS = [
    "/swagger.json", "/openapi.json", "/api-docs", "/api-docs.json",
    "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/api/swagger.json", "/api/openapi.json", "/api/swagger",
    "/api/v1/swagger.json", "/api/v2/swagger.json",
]


def _find_swagger(client, base, findings):
    """Find the Swagger/OpenAPI spec."""
    for path in SWAGGER_PATHS:
        url = base + path
        r = client.get(url, timeout=10)
        if r.ok and r.status == 200 and r.body.strip().startswith("{"):
            try:
                spec = json.loads(r.body)
                if "openapi" in spec or "swagger" in spec or "paths" in spec:
                    found(f"Found spec: {url}")
                    return url, spec
            except Exception:
                pass
    return None, None


def _fuzz_endpoint(client, base, endpoint, method, findings):
    """Fuzz a single endpoint."""
    # replace path params with test values
    path = endpoint
    import re
    path = re.sub(r"\{[^}]+\}", "1", path)
    url = base + path
    try:
        if method == "GET":
            r = client.get(url, timeout=10)
        elif method == "POST":
            r = client.post(url, json_body={"test": "wanda"})
        elif method == "PUT":
            r = client.put(url, json_body={"test": "wanda"})
        elif method == "DELETE":
            r = client.request("DELETE", url, timeout=10)
        else:
            return None
        return {"status": r.status, "size": len(r.body or "")}
    except Exception:
        return None


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    methods = [m.strip().upper() for m in options.get("METHODS", "").split(",") if m.strip()]
    delay = float(options.get("DELAY", "0.3"))

    client = get_client(findings.workspace if findings else "default")
    module("SWAGGER API FUZZING")
    info(f"Target: {target}")

    # 1. find spec
    divider()
    info("searching for Swagger/OpenAPI spec...")
    spec_url, spec = _find_swagger(client, target, findings)

    if not spec:
        info("no spec found — checking common endpoints")
        return

    info(f"spec: {spec_url}")
    info(f"openapi version: {spec.get('openapi', spec.get('swagger', '?'))}")
    title = spec.get("info", {}).get("title", "?")
    info(f"title: {title}")

    # 2. extract endpoints
    paths = spec.get("paths", {})
    info(f"total paths in spec: {len(paths)}")

    if not paths:
        warn("no paths in spec")
        return

    divider()
    info("endpoints discovered:")

    # show interesting ones
    interesting_words = ["admin", "user", "internal", "debug", "export",
                         "import", "backup", "config", "secret", "token", "auth",
                         "execute", "run", "eval", "system", "shell"]
    interesting = []
    for path, methods_info in paths.items():
        for method in methods_info.keys():
            if method.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                all_methods = ",".join(m.upper() for m in methods_info.keys()
                                       if m.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH"))
                is_interesting = any(w in path.lower() for w in interesting_words)
                if is_interesting:
                    interesting.append((path, all_methods))
                    warn(f"  {all_methods:15} {path}")
                else:
                    print(f"  {C.CYAN}{all_methods:15}{C.RESET} {path}")

    # 3. fuzz interesting endpoints
    if interesting:
        divider()
        info(f"fuzzing {len(interesting)} interesting endpoint(s)")

        for path, _ in interesting[:15]:
            for method in methods:
                res = _fuzz_endpoint(client, target, path, method, findings)
                if not res:
                    continue
                if res["status"] in (200, 201, 204):
                    found(f"  {method} {path} → {res['status']} ({res['size']}B)")
                    if findings:
                        findings.add_vuln({
                            "type": "swagger_endpoint_accessible",
                            "url": f"{target}{path}",
                            "detail": f"{method} {res['status']}",
                        }, severity="INFO")
                    break
                elif res["status"] == 401:
                    info(f"  {method} {path} → 401 auth required")
                    break
                time.sleep(delay)

    divider()
    success(f"Swagger fuzzing complete — {len(paths)} endpoints, {len(interesting)} interesting")

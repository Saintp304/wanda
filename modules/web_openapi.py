# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_openapi.py — REPLACE. Finds spec, parses, exports endpoints to findings.
import urllib.parse
import json
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_openapi",
    "category": "web",
    "description": "Swagger/OpenAPI discovery — spec parse, endpoint inventory",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None, "MAX_ENDPOINTS": "200"}
REQUIRED = ["TARGET"]

CANDIDATES = [
    "/swagger.json", "/openapi.json", "/api-docs", "/api-docs.json",
    "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/api/swagger.json", "/api/openapi.json", "/swagger-ui/",
    "/swagger-ui.html", "/api/swagger", "/api/docs",
    "/v1/swagger.json", "/v2/swagger.json", "/v1/openapi.json",
]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    max_endpoints = int(options.get("MAX_ENDPOINTS", "200"))

    client = get_client(findings.workspace if findings else "default")
    module("OPENAPI / SWAGGER DISCOVERY")
    info(f"Target: {target}")

    found_json = None
    for path in CANDIDATES:
        url = target + path
        r = client.get(url, headers={"Accept": "application/json,text/html"})
        if not r.ok:
            continue
        if r.status == 200 and r.body.lstrip().startswith("{"):
            try:
                spec = json.loads(r.body)
                if "openapi" in spec or "swagger" in spec or "paths" in spec:
                    found(f"spec: {url}")
                    found_json = (url, spec)
                    break
            except Exception:
                pass
        elif r.status == 200 and "swagger" in r.body.lower() and "<html" in r.body.lower():
            found(f"Swagger UI page: {url}")
            if findings:
                findings.add_vuln({
                    "type": "swagger_ui_exposed",
                    "url": url,
                    "detail": "Swagger UI — endpoint list visible",
                }, severity="LOW")

    if found_json:
        url, spec = found_json
        endpoints = []
        for path, methods in (spec.get("paths") or {}).items():
            for method in methods.keys():
                if method.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                    endpoints.append((method.upper(), path))

        info(f"endpoints in spec: {len(endpoints)}")
        for method, path in endpoints[:max_endpoints]:
            print(f"  {C.CYAN}{method:6}{C.RESET} {path}")
        if len(endpoints) > max_endpoints:
            info(f"... and {len(endpoints) - max_endpoints} more")

        # analyze for interesting endpoints
        interesting = []
        for method, path in endpoints:
            low = path.lower()
            if any(k in low for k in ("admin", "debug", "internal", "actuator",
                                       "metrics", "health", "config", "export",
                                       "import", "backup", "test", "swagger")):
                interesting.append((method, path))
        if interesting:
            divider()
            info(f"interesting endpoints ({len(interesting)}):")
            for method, path in interesting[:20]:
                warn(f"  {method:6} {path}")

        if findings:
            findings.add_vuln({
                "type": "openapi_exposed",
                "url": url,
                "detail": f"{len(endpoints)} endpoints documented, {len(interesting)} interesting",
            }, severity="MEDIUM")

    divider()
    if found_json:
        success("OpenAPI discovery complete")
    else:
        info("OpenAPI discovery complete — no exposed spec")
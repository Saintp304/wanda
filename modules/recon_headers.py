# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/recon_headers.py — REPLACE. Auto-expands hosts/ports from findings.
import re
from core.colors import emit, C, module, info, found, warn, err, divider
from core.http import get_client

MODULE_INFO = {
    "name": "recon_headers",
    "category": "recon",
    "description": "HTTP security posture — auto-expands hosts/ports from findings",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None, "EXPAND": "yes"}
REQUIRED = ["TARGET"]

SECURITY_HEADERS = {
    "Content-Security-Policy": ("MEDIUM", "CSP missing"),
    "Strict-Transport-Security": ("MEDIUM", "HSTS missing"),
    "X-Content-Type-Options": ("LOW", "MIME sniffing"),
    "X-Frame-Options": ("LOW", "clickjacking"),
    "Referrer-Policy": ("LOW", "referrer leak"),
    "Permissions-Policy": ("INFO", "no permissions policy"),
}


def _analyze_one(client, url, findings):
    r = client.get(url)
    if not r.ok:
        warn(f"  {url} → {r.error}")
        return 0
    info(f"HTTP {r.status}  |  {len(r.body)}B  |  {r.elapsed * 1000:.0f}ms  |  {url}")
    hlow = {k.lower(): v for k, v in r.headers.items()}
    hits = 0

    # missing headers
    missing = [h for h in SECURITY_HEADERS if h.lower() not in hlow]
    if missing:
        warn(f"  missing: {', '.join(missing)}")
        hits += 1
        if findings:
            findings.add_vuln({
                "type": "missing_security_headers",
                "url": url,
                "detail": missing,
            }, severity="MEDIUM")
    else:
        found(f"  all core security headers present")

    # version leaks
    for vh in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        if vh.lower() in hlow:
            val = hlow[vh.lower()]
            m = re.search(r"(\d+(?:\.\d+)+)", val)
            if m:
                warn(f"  version leak: {vh}: {val}")
                hits += 1

    # CORS
    acao = hlow.get("access-control-allow-origin", "")
    if acao == "*":
        warn(f"  CORS: * allowed")
        if findings:
            findings.add_vuln({"type": "cors_wildcard", "url": url,
                               "detail": "ACAO=*"}, severity="MEDIUM")

    # cookies
    for k, v in r.headers.items():
        if k.lower() == "set-cookie":
            name = v.split("=", 1)[0].strip()
            lv = v.lower()
            issues = []
            if "; secure" not in lv: issues.append("no Secure")
            if "; httponly" not in lv: issues.append("no HttpOnly")
            if issues:
                warn(f"  cookie {name}: {', '.join(issues)}")

    return hits


def run(options, findings=None):
    given = options["TARGET"].strip()
    expand = options.get("EXPAND", "yes").lower() == "yes"
    client = get_client(findings.workspace if findings else "default")
    module("HTTP SECURITY POSTURE")
    info(f"Input target: {given}")

    if expand and findings:
        targets = findings.expand_targets(given, mode="urls")
        info(f"findings expansion: {len(targets)} URL(s)")
    else:
        targets = [given if "://" in given else "http://" + given]

    # dedup, cap
    targets = list(dict.fromkeys(targets))[:30]

    divider()
    total = 0
    for i, url in enumerate(targets, 1):
        info(f"[{i}/{len(targets)}] {url}")
        try:
            total += _analyze_one(client, url, findings)
        except KeyboardInterrupt:
            break
        except Exception as e:
            warn(f"  error: {e}")

    divider()
    emit(f"{C.GREEN}[SUCCESS]{C.RESET} posture analysis complete — {total} issue(s) across {len(targets)} target(s)")
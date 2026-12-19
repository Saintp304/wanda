# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_iis_shortname.py — NEW FILE. IIS 8.3 shortname enumeration.
import urllib.parse
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_iis_shortname",
    "category": "web",
    "description": "IIS 8.3 shortname enumeration — discover hidden file names",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "MAX_ATTEMPTS": "200",
    "DELAY": "0.05",
}
REQUIRED = ["TARGET"]

# Common starting characters for shortname enumeration
# (this is NOT a full brute force — the technique uses status code differences)
# The technique: request /path/a*.aspx or /path/as*.aspx, look for 404 vs 400 response
# Shortnames look like: ~1, ABCDEF~1.ASP, etc.

SHORTNAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789_"

# Paths to check for IIS
CHECK_PATHS = [
    "/", "/admin/", "/bin/", "/app_code/", "/app_data/",
    "/uploads/", "/files/", "/images/", "/scripts/",
]


def _test_shortname(client, base_url, prefix, shortname):
    """Test if a shortname exists using the * wildcard technique."""
    # URLs like: /path/file~1.*
    test_urls = [
        base_url + prefix + shortname,
        base_url + prefix + shortname + ".*",
        base_url + prefix + shortname + ".*/",
    ]
    for url in test_urls:
        try:
            r = client.get(url, timeout=6)
            if not r.ok:
                continue
            # IIS shortname response characteristic:
            # 404 = not found
            # 400 = invalid request (IIS rejects ~ in URL → shortnames exist)
            # 500 = server error
            # 200 = possible hit
            if r.status == 400:
                return True, r.status, "400 Invalid URL"
            if r.status == 500:
                return True, r.status, "500 server error"
            # 404 — no
        except Exception:
            pass
    return False, None, ""


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    max_attempts = int(options.get("MAX_ATTEMPTS", "200"))
    delay = float(options.get("DELAY", "0.05"))

    client = get_client(findings.workspace if findings else "default")
    module("IIS SHORTNAME ENUMERATION")
    info(f"Target: {target}")

    # first check if IIS
    r0 = client.get(target, timeout=8)
    if not r0.ok:
        err(f"cannot reach target: {r0.error}")
        return
    server = r0.headers.get("Server", "?")
    info(f"Server: {server}")
    if "iis" not in server.lower() and "microsoft" not in server.lower():
        warn("Server header doesn't say IIS — this only works on IIS")
        warn("still attempting...")

    # detect path that responds with 400 (IIS shortname indicator)
    divider()
    info("testing for IIS shortname behavior...")
    test_paths = []
    for prefix in CHECK_PATHS:
        url = target.rstrip("/") + prefix + "a~1.*"
        r = client.get(url, timeout=6)
        if not r.ok:
            continue
        if r.status == 400:
            found(f"  IIS SHORTNAME active on {prefix} (400 response)")
            test_paths.append(prefix)
        elif r.status == 200:
            info(f"  {prefix} returned 200 — checking if shortname exists")

    if not test_paths:
        info("no IIS shortname behavior detected")
        info("either not IIS, or shortnames not enabled")
        divider()
        success("IIS shortname check complete")
        return

    divider()
    info(f"enumerating shortnames on {len(test_paths)} path(s)")
    info(f"max attempts: {max_attempts}")

    hits = 0
    attempts = 0
    for prefix in test_paths:
        # try all first chars + wildcard
        for ch in SHORTNAME_CHARS:
            if attempts >= max_attempts:
                break
            attempts += 1
            # Try single char + ~1.*
            shortname = ch.upper() + "~1"
            found_short, status, detail = _test_shortname(client, target, prefix, shortname)
            if found_short:
                found(f"  {prefix}{shortname} → {detail}")
                hits += 1
                if findings:
                    findings.add_vuln({
                        "type": "iis_shortname",
                        "url": target.rstrip("/") + prefix + shortname,
                        "detail": f"shortname exists: {prefix}{shortname} ({detail})",
                    }, severity="INFO")
            if delay:
                import time
                time.sleep(delay)

    divider()
    if hits:
        success(f"IIS shortname — {hits} shortname(s) found")
        info("next: manually confirm filename — try GET /path/SHORTNAME~1.ASPX")
    else:
        info("no shortnames found")
    info("note: full shortname enumeration requires the fuxploider/IIS-ShortName-Scanner tool")

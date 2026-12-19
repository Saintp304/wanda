# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_csrf.py — REPLACE. Token presence + SameSite + heuristics.
import re
import urllib.parse
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_csrf",
    "category": "web",
    "description": "CSRF check — token presence, SameSite cookie audit",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None}
REQUIRED = ["TARGET"]

CSRF_NAME_RE = re.compile(r"(csrf|token|nonce|authenticity|__requestverification)", re.I)


def _fetch_forms(client, url):
    r = client.get(url)
    if not r.ok:
        return [], r
    forms = re.findall(r"<form[^>]*>.*?</form>", r.body, re.I | re.S)
    return forms, r


def _form_fields(form_html):
    names = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', form_html, re.I)
    return names


def _form_method(form_html):
    m = re.search(r'method=["\']([^"\']+)["\']', form_html, re.I)
    return (m.group(1) if m else "get").lower()


def _check_cookies_for_samesite(headers):
    """Parse Set-Cookie headers, check SameSite flags."""
    sc_headers = []
    for k, v in headers.items():
        if k.lower() == "set-cookie":
            sc_headers.append(v)
    results = []
    for sc in sc_headers:
        name = sc.split("=", 1)[0].strip()
        m = re.search(r"samesite=(\w+)", sc, re.I)
        samesite = m.group(1).lower() if m else "unset"
        results.append((name, samesite))
    return results


def run(options, findings=None):
    target = options["TARGET"].strip()
    client = get_client(findings.workspace if findings else "default")
    module("CSRF CHECK")
    info(f"Target: {target}")

    forms, r = _fetch_forms(client, target)
    if not r.ok:
        err(f"could not fetch: {r.error}")
        return

    # 1. form token audit
    if not forms:
        info("no forms found on page")
    else:
        info(f"found {len(forms)} form(s)")
        missing = 0
        for i, form in enumerate(forms, 1):
            method = _form_method(form)
            if method != "post":
                continue
            fields = _form_fields(form)
            has_csrf = any(CSRF_NAME_RE.search(f) for f in fields)
            if has_csrf:
                found(f"form #{i} (POST) has CSRF-like field")
            else:
                missing += 1
                warn(f"form #{i} (POST) has NO CSRF token — fields: {', '.join(fields[:10])}")
                if findings:
                    findings.add_vuln({
                        "type": "csrf_missing_token",
                        "url": target,
                        "detail": f"form #{i} POST without CSRF, fields: {fields[:10]}",
                    }, severity="MEDIUM")
        if missing == 0:
            info("all POST forms have CSRF tokens")

    # 2. SameSite cookie audit
    divider()
    info("Cookie SameSite audit:")
    same_sites = _check_cookies_for_samesite(r.headers)
    if not same_sites:
        info("  no Set-Cookie headers")
    else:
        for name, ss in same_sites:
            if ss in ("none", "unset"):
                warn(f"  {name}: SameSite={ss}  → CSRF possible on state-changing requests")
                if findings:
                    findings.add_vuln({
                        "type": "csrf_weak_samesite",
                        "url": target,
                        "detail": f"cookie {name}: SameSite={ss}",
                    }, severity="MEDIUM")
            else:
                found(f"  {name}: SameSite={ss}")

    divider()
    success("CSRF check complete")
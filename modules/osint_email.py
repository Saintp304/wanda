# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_email.py — NEW FILE. Email format discovery.
import socket
import urllib.request
import urllib.error
import json
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_email",
    "category": "recon",
    "description": "Email format — guess company emails, check MX, verify pattern",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "NAMES": "",       # optional: comma-separated names to test
    "MAX_GUESSES": "5",
}
REQUIRED = ["DOMAIN"]


def _check_mx(domain):
    """Check MX records for the domain."""
    import subprocess
    try:
        out = subprocess.check_output(
            ["dig", "+short", domain, "MX"],
            stderr=subprocess.DEVNULL, timeout=8
        ).decode("utf-8", "ignore")
        mxs = []
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                mxs.append((parts[-1].rstrip("."), parts[0]))
        return mxs
    except Exception:
        return []


def _hunter_search(domain, api_key):
    """Hunter.io search — needs API key."""
    try:
        url = f"https://api.hunter.io/v2/domain-search?domain={domain}&api_key={api_key}"
        req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except Exception as e:
        return {"_error": str(e)}


def run(options, findings=None):
    domain = options["DOMAIN"].strip().lower()
    names_opt = options.get("NAMES", "").strip()

    module("EMAIL DISCOVERY")
    info(f"Domain: {domain}")

    # 1. MX records
    divider()
    info("MX records:")
    mxs = _check_mx(domain)
    if mxs:
        for mx, prio in mxs[:5]:
            print(f"  {C.CYAN}priority {prio}{C.RESET}: {mx}")
    else:
        info("  no MX records found — domain may not have email")

    # 2. Common email formats
    divider()
    info("common formats:")
    formats = [
        "first.last@{domain}",
        "firstlast@{domain}",
        "first_last@{domain}",
        "f.last@{domain}",
        "first@{domain}",
        "flast@{domain}",
        "firstl@{domain}",
        "first.last.{domain}",
    ]
    for fmt in formats:
        print(f"  {fmt}")

    # 3. If names provided, generate candidate emails
    if names_opt:
        divider()
        info(f"generating for names: {names_opt}")
        names = [n.strip().lower() for n in names_opt.split(",") if n.strip()]
        candidates = []
        for name in names:
            parts = name.split()
            if len(parts) >= 2:
                f, l = parts[0], parts[-1]
                candidates.extend([
                    f"{f}.{l}@{domain}",
                    f"{f}{l}@{domain}",
                    f"{f}_{l}@{domain}",
                    f"{f}@{domain}",
                    f"{l}@{domain}",
                    f"{f[0]}{l}@{domain}",
                    f"{f}{l[0]}@{domain}",
                ])
            else:
                candidates.append(f"{name}@{domain}")
        for c in candidates[:20]:
            print(f"  {C.CYAN}{c}{C.RESET}")
    else:
        info("tip: set NAMES='John Doe, Jane Smith' to generate candidate emails")

    # 4. Hunter.io lookup if API key provided
    api_key = options.get("HUNTER_KEY", "").strip()
    if api_key:
        divider()
        info("Hunter.io lookup...")
        result = _hunter_search(domain, api_key)
        if "_error" in result:
            warn(f"  error: {result['_error']}")
        else:
            emails = result.get("data", {}).get("emails", [])
            if emails:
                found(f"Hunter returned {len(emails)} email(s)")
                for e in emails[:20]:
                    value = e.get("value", "")
                    if value:
                        print(f"  {C.CYAN}{value}{C.RESET}  ({e.get('type', '?')}, confidence {e.get('confidence', '?')})")
            else:
                info("  no emails from Hunter")

    divider()
    success("email discovery complete")
    info("note: email verification needs SMTP probe — not included here")

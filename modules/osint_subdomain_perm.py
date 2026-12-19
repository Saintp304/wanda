# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_subdomain_perm.py — NEW FILE. Subdomain permutations.
import socket
import re
import itertools
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_subdomain_perm",
    "category": "recon",
    "description": "Subdomain permutations — mutate known subdomains",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "KNOWN_SUBS": "",       # comma-separated known subs
    "THREADS": "30",
    "TIMEOUT": "3",
}
REQUIRED = ["DOMAIN"]

# mutation rules — apply to each known subdomain
def _mutate_sub(sub):
    """Generate variations of a subdomain prefix."""
    words = []
    # word level
    for w in ["dev", "test", "staging", "stage", "prod", "qa", "uat", "api",
              "admin", "internal", "corp", "app", "web", "portal", "auth",
              "backend", "frontend", "cdn", "static", "media", "img", "files",
              "upload", "download", "beta", "alpha", "demo", "sandbox",
              "old", "new", "v1", "v2", "v3", "mobile", "m", "wap"]:
        words.append(f"{sub}-{w}")
        words.append(f"{sub}{w}")
        words.append(f"{w}-{sub}")
        words.append(f"{w}{sub}")
    words.append(f"{sub}1")
    words.append(f"{sub}2")
    words.append(f"{sub}01")
    words.append(f"{sub}-01")
    words.append(f"{sub}-new")
    words.append(f"{sub}-old")
    return set(words)


def _resolve(host, timeout):
    try:
        ip = socket.gethostbyname(host)
        return host, ip
    except Exception:
        return None


def run(options, findings=None):
    domain = options["DOMAIN"].strip().lower()
    known = [s.strip().lower() for s in options.get("KNOWN_SUBS", "").split(",") if s.strip()]
    threads = int(options.get("THREADS", "30"))
    timeout = int(options.get("TIMEOUT", "3"))

    module("SUBDOMAIN PERMUTATIONS")
    info(f"Domain: {domain}")

    if not known:
        # default prefixes
        known = ["www", "mail", "api", "admin"]
        info(f"no KNOWN_SUBS given — using defaults: {', '.join(known)}")
    else:
        info(f"known subdomains: {', '.join(known[:10])}")
        if len(known) > 10:
            info(f"... +{len(known) - 10} more")

    # generate permutations
    all_subs = set()
    for sub in known:
        if "." in sub:
            # full hostname — extract prefix
            prefix = sub.split(".")[0]
        else:
            prefix = sub
        all_subs |= _mutate_sub(prefix)

    # add domain
    candidates = sorted(set(f"{p}.{domain}" for p in all_subs))
    info(f"generated {len(candidates)} candidate subdomains")

    divider()
    info("resolving...")

    live = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(lambda h: _resolve(h, timeout), candidates):
            if res:
                host, ip = res
                live.append((host, ip))
                found(f"  {host} → {ip}")
                if findings:
                    findings.add_host(host)

    divider()
    if live:
        success(f"found {len(live)} live subdomain(s) from {len(candidates)} candidates")
    else:
        info("no live subdomains discovered")

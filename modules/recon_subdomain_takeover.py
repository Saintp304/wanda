# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/recon_subdomain_takeover.py — NEW FILE. Creates modules/recon_subdomain_takeover.py
# Checks subdomains for dangling CNAMEs pointing at unclaimed services.
import socket
import urllib.request
import urllib.error
import json
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "recon_subdomain_takeover",
    "category": "recon",
    "description": "Subdomain takeover — dangling CNAME detection",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,          # single domain
    "SUBDOMAINS": "",       # optional comma-separated list (from recon_subdomains)
    "THREADS": "20",
}
REQUIRED = ["RHOST"]

# known-vulnerable fingerprints — CNAME targets + error messages
FINGERPRINTS = [
    ("amazonaws.com", "NoSuchBucket", "S3"),
    ("herokudns.com", "No such app", "Heroku"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("cloudfront.net", "Bad Request: ERROR: The request could not be satisfied", "CloudFront"),
    ("azurewebsites.net", "Error 404 - Web app not found", "Azure"),
    ("azureedge.net", "Error 404 - Web app not found", "Azure CDN"),
    ("trafficmanager.net", "Error 404 - Web app not found", "Azure Traffic Manager"),
    ("wordpress.com", "Do you want to register", "WordPress"),
    ("readthedocs.io", "unknown to Read the Docs", "ReadTheDocs"),
    ("cargo.collective.com", "404 Not Found", "Cargo"),
    ("surge.sh", "project not found", "Surge"),
    ("bitbucket.io", "Repository not found", "Bitbucket"),
    ("ghost.io", "Domain error", "Ghost"),
    ("statuspage.io", "the page you were looking for doesn't exist", "StatusPage"),
    ("myshopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
    ("zendesk.com", "Help Center Closed", "Zendesk"),
    ("fastly.net", "Fastly error: unknown domain", "Fastly"),
    ("pantheonsite.io", "The gods are wise", "Pantheon"),
]


def _cname(host):
    try:
        out = socket.gethostbyname_ex(host)
        # gethostbyname_ex returns (name, aliases, ips) — aliases may contain CNAME chain
        return out[1]
    except Exception:
        return []


def _fetch_body(host, timeout=8):
    for proto in ("http://", "https://"):
        try:
            req = urllib.request.Request(proto + host, headers={
                "User-Agent": "Mozilla/5.0 (compatible; Wanda-TakeoverCheck/1.0)",
            })
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return proto, r.status, r.read(10000).decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            try:
                return proto, e.code, e.read(10000).decode("utf-8", "ignore")
            except Exception:
                pass
        except Exception:
            continue
    return None, None, ""


def _check_one(host):
    # get CNAME chain
    aliases = _cname(host)
    cname_str = " ".join(aliases).lower() if aliases else ""

    # fetch body
    proto, status, body = _fetch_body(host)

    # match fingerprints
    for pattern, err_msg, service in FINGERPRINTS:
        if pattern in cname_str or pattern in (body or "").lower():
            if err_msg.lower() in (body or "").lower():
                return {
                    "host": host,
                    "cname": cname_str,
                    "service": service,
                    "evidence": err_msg,
                    "status": status,
                    "severity": "HIGH",
                }
    return None


def run(options, findings=None):
    domain = options["RHOST"].strip().lower()
    sub_list = options.get("SUBDOMAINS", "").strip()
    threads = max(1, min(50, int(options.get("THREADS", "20"))))

    module("SUBDOMAIN TAKEOVER CHECK")
    info(f"Domain: {domain}")

    # build target list
    if sub_list:
        candidates = [s.strip() for s in sub_list.split(",") if s.strip()]
        info(f"using {len(candidates)} provided subdomains")
    else:
        # probe common prefixes
        prefixes = ["www", "mail", "shop", "blog", "dev", "staging", "test",
                    "api", "app", "portal", "admin", "cdn", "static", "assets",
                    "docs", "help", "support", "status", "info", "m", "beta",
                    "demo", "qa", "uat", "preview", "old", "new", "v2", "vpn"]
        candidates = [f"{p}.{domain}" for p in prefixes]
        info(f"probing {len(candidates)} common subdomains")
        if findings:
            # if we have hosts from prior recon, use those too
            try:
                prior = findings.data.get("hosts", [])
                for h in prior:
                    if h.endswith("." + domain) and h not in candidates:
                        candidates.append(h)
            except Exception:
                pass

    divider()
    info("checking...")

    hits = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(_check_one, candidates):
            if res:
                hits.append(res)
                found(f"TAKEOVER: {res['host']}")
                warn(f"  service: {res['service']}  |  cname: {res['cname'] or '?'}")
                warn(f"  evidence: {res['evidence'][:80]}")
                if findings:
                    findings.add_vuln({
                        "type": "subdomain_takeover",
                        "url": res["host"],
                        "detail": f"{res['service']}: {res['evidence'][:120]}",
                    }, severity="HIGH")

    divider()
    if hits:
        success(f"takeover check complete — {len(hits)} vulnerable subdomain(s)")
    else:
        info(f"takeover check complete — {len(candidates)} checked, none vulnerable")
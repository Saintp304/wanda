# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_cert.sh — NEW FILE. Cert transparency log search (comprehensive).
import urllib.request
import urllib.error
import json
import urllib.parse
import re
import socket
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_cert",
    "category": "recon",
    "description": "Certificate transparency search — crt.sh, certspotter, Entrust",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "MAX_RESULTS": "100",
    "SOURCES": "crtsh,certspotter",
}
REQUIRED = ["DOMAIN"]


def _crtsh_search(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2",
                                                "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
            if isinstance(data, list):
                return data
    except Exception:
        return None


def _certspotter_search(domain):
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
            return data
    except Exception:
        return None


def run(options, findings=None):
    domain = options["DOMAIN"].strip().lower()
    max_results = int(options.get("MAX_RESULTS", "100"))
    sources = [s.strip() for s in options.get("SOURCES", "crtsh,certspotter").split(",") if s.strip()]

    module("CERTIFICATE TRANSPARENCY SEARCH")
    info(f"Domain: {domain}")
    info(f"Sources: {', '.join(sources)}")

    subdomains = set()
    issuers = set()
    expired_certs = []

    if "crtsh" in sources:
        divider()
        info("querying crt.sh...")
        try:
            data = _crtsh_search(domain)
            if data:
                info(f"crt.sh returned {len(data)} record(s)")
                for entry in data[:max_results]:
                    names = entry.get("name_value", "").split("\n")
                    for n in names:
                        n = n.strip().lower().lstrip("*.")
                        if n.endswith("." + domain) and n != domain:
                            subdomains.add(n)
                    issuer = entry.get("issuer_name", "")
                    if issuer:
                        issuers.add(issuer[:80])
            else:
                info("crt.sh: no data")
        except Exception as e:
            warn(f"crt.sh error: {e}")

    if "certspotter" in sources:
        divider()
        info("querying certspotter...")
        try:
            data = _certspotter_search(domain)
            if data and isinstance(data, list):
                info(f"certspotter returned {len(data)} cert(s)")
                for entry in data[:max_results]:
                    for name in entry.get("dns_names", []):
                        name = name.strip().lower().lstrip("*.")
                        if name.endswith("." + domain) and name != domain:
                            subdomains.add(name)
            else:
                info("certspotter: no data")
        except Exception as e:
            warn(f"certspotter error: {e}")

    divider()
    info(f"unique subdomains: {len(subdomains)}")
    for s in sorted(subdomains)[:30]:
        print(f"  {C.CYAN}{s}{C.RESET}")
        if findings:
            findings.add_host(s)
    if len(subdomains) > 30:
        info(f"... +{len(subdomains) - 30} more")

    # analyze issuers
    if issuers:
        divider()
        info(f"certificate issuers ({len(issuers)} unique):")
        for issuer in sorted(issuers)[:10]:
            print(f"  {C.DIM}{issuer}{C.RESET}")

    # resolve to check which are live
    divider()
    info("resolving discovered subdomains...")
    live = 0
    for s in sorted(subdomains)[:50]:
        try:
            ip = socket.gethostbyname(s)
            found(f"  LIVE: {s} → {ip}")
            live += 1
        except Exception:
            pass

    divider()
    success(f"CT search complete — {len(subdomains)} subdomains, {live} live")
    if findings and subdomains:
        findings.add_vuln({
            "type": "ct_subdomains",
            "url": f"https://crt.sh/?q=%25.{domain}",
            "detail": f"{len(subdomains)} subdomains from CT logs",
        }, severity="INFO")

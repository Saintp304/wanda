# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_shodan.py — NEW FILE. Shodan-style host lookup (uses public APIs).
import urllib.request
import urllib.error
import json
import socket
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_shodan",
    "category": "recon",
    "description": "Shodan-style lookup — public data from Shodan, Censys, HackerTarget",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "SHODAN_API": "",       # optional: shodan API key
    "USE_HACKERTARGET": "yes",
    "USE_INTERNETDB": "yes",
}
REQUIRED = ["RHOST"]


def _http_json(url, timeout=15):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; Wanda-OSINT/1.0)",
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except urllib.error.HTTPError as e:
        return {"_error": f"HTTP {e.code}"}
    except Exception as e:
        return {"_error": str(e)}


def _shodan_host(ip, api_key):
    """Shodan Host lookup (needs API key)."""
    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
    return _http_json(url)


def _hackertarget_hostsearch(ip):
    """HackerTarget free host search."""
    url = f"https://api.hackertarget.com/hostsearch/?q={ip}"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read().decode("utf-8", "ignore")
    except Exception as e:
        return None


def _internetdb_lookup(ip):
    """InternetDB.sh — free Shodan-like API."""
    url = f"https://internetdb.shodan.io/{ip}"
    return _http_json(url)


def run(options, findings=None):
    host = options["RHOST"].strip()
    api_key = options.get("SHODAN_API", "").strip()
    use_ht = options.get("USE_HACKERTARGET", "yes").lower() == "yes"
    use_idb = options.get("USE_INTERNETDB", "yes").lower() == "yes"

    module("SHODAN-STYLE RECON")
    info(f"Target: {host}")

    # resolve IP
    try:
        ip = socket.gethostbyname(host)
        info(f"IP: {ip}")
    except Exception:
        try:
            import ipaddress
            ip = str(ipaddress.ip_address(host))
        except Exception:
            err(f"cannot resolve: {host}")
            return

    # 1. InternetDB (free, no API key needed — Shodan-owned)
    if use_idb:
        divider()
        info("InternetDB lookup (shodan.io free)")
        data = _internetdb_lookup(ip)
        if data and "_error" not in data:
            info(f"hostnames: {data.get('hostnames', [])[:5]}")
            info(f"ports: {data.get('ports', [])[:20]}")
            info(f"cpes: {data.get('cpes', [])[:3]}")
            info(f"vulns: {data.get('vulns', [])[:10]}")
            tags = data.get("tags", [])
            if tags:
                info(f"tags: {', '.join(tags[:10])}")

            if data.get("ports"):
                found(f"Open ports from InternetDB: {data['ports']}")
                if findings:
                    for port in data["ports"]:
                        findings.add_port(host, port, service="internetdb")

            if data.get("vulns"):
                warn(f"Known CVEs: {', '.join(data['vulns'][:10])}")
                if findings:
                    for cve in data["vulns"][:5]:
                        findings.add_vuln({
                            "type": "known_cve",
                            "url": f"{host}:{ip}",
                            "detail": f"CVE {cve} — from InternetDB",
                        }, severity="HIGH")

            if data.get("hostnames"):
                for h in data.get("hostnames", []):
                    if findings:
                        findings.add_host(h)
        else:
            info(f"InternetDB: {data.get('_error', 'no data')}")

    # 2. HackerTarget host search — similar hosts
    if use_ht:
        divider()
        info("HackerTarget hostsearch")
        result = _hackertarget_hostsearch(host)
        if result and "error" not in result.lower():
            lines = [l.strip() for l in result.strip().splitlines() if l.strip()]
            info(f"found {len(lines)} host entries")
            for line in lines[:20]:
                print(f"  {C.CYAN}{line[:120]}{C.RESET}")
                if findings and "," in line:
                    parts = line.split(",")
                    if len(parts) >= 2:
                        findings.add_host(parts[0].strip())
        else:
            info(f"HackerTarget: {result[:100] if result else 'no data'}")

    # 3. Shodan API if key provided
    if api_key:
        divider()
        info("Shodan host lookup")
        data = _shodan_host(ip, api_key)
        if data and "_error" not in data:
            info(f"org: {data.get('org', '?')}")
            info(f"country: {data.get('country_name', '?')}")
            info(f"hostnames: {data.get('hostnames', [])[:10]}")
            info(f"domains: {data.get('domains', [])[:10]}")
            info(f"os: {data.get('os', '?')}")
            info(f"ports: {data.get('ports', [])[:20]}")

            if data.get("data"):
                divider()
                info(f"services ({len(data['data'])}):")
                for svc in data["data"][:10]:
                    port = svc.get("port", "?")
                    product = svc.get("product", "?")
                    version = svc.get("version", "")
                    banner = (svc.get("data", "") or "").splitlines()[0][:60]
                    print(f"  {C.CYAN}:{port}{C.RESET} {product} {version} — {banner}")
                    if findings:
                        findings.add_port(host, port, service=product)
        else:
            info(f"Shodan API: {data.get('_error', 'no key or failed')}")

    divider()
    success("Shodan-style recon complete")
    if not api_key:
        info("tip: for full Shodan data, get a free API key from shodan.io")
        info("     set SHODAN_API=<key> when running")

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_reverse_ip.py — NEW FILE. Reverse IP lookup — find co-hosted domains.
import urllib.request
import urllib.error
import json
import socket
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_reverse_ip",
    "category": "recon",
    "description": "Reverse IP — find domains hosted on same IP (HackerTarget, ViewDNS)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "SOURCE": "hackertarget",
    "MAX_RESULTS": "50",
}
REQUIRED = ["RHOST"]


def _hackertarget_reverse(ip):
    url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read().decode("utf-8", "ignore")
    except Exception:
        return None


def _viewdns_reverse(ip):
    """ViewDNS alternative (no API key needed)."""
    url = f"https://viewdns.info/reverseip/?host={ip}&t=1"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read().decode("utf-8", "ignore")
            # parse the domain table
            domains = re.findall(r"<td>([a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,})</td>", body)
            return domains
    except Exception:
        return None


def _rapiddns_reverse(ip):
    """RapidDNS — fast, no key."""
    url = f"https://rapiddns.io/sameip/{ip}?full=1"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read().decode("utf-8", "ignore")
            domains = re.findall(r"<td>([a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,})</td>", body)
            return domains
    except Exception:
        return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    source = options.get("SOURCE", "hackertarget").lower()
    max_results = int(options.get("MAX_RESULTS", "50"))

    module("REVERSE IP LOOKUP")
    info(f"Target: {host}")

    # resolve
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

    divider()
    domains_found = []

    if source in ("hackertarget", "all"):
        info("querying hackertarget...")
        result = _hackertarget_reverse(ip)
        if result and "error" not in result.lower() and "no records" not in result.lower():
            lines = [l.strip() for l in result.strip().splitlines() if l.strip()]
            info(f"hackertarget returned {len(lines)} domain(s)")
            for line in lines[:max_results]:
                domain = line.split()[0]
                if domain and "." in domain and domain not in domains_found:
                    domains_found.append(domain)
                    found(f"  {domain}")
                    if findings:
                        findings.add_host(domain)
        else:
            info(f"hackertarget: {result[:100] if result else 'no data'}")

    if source in ("viewdns", "all") or not domains_found:
        divider()
        info("querying viewdns...")
        domains = _viewdns_reverse(ip)
        if domains:
            info(f"viewdns returned {len(domains)} result(s)")
            for d in domains[:max_results]:
                if d not in domains_found:
                    domains_found.append(d)
                    found(f"  {d}")
                    if findings:
                        findings.add_host(d)

    if source in ("rapiddns", "all") or not domains_found:
        divider()
        info("querying rapiddns...")
        domains = _rapiddns_reverse(ip)
        if domains:
            info(f"rapiddns returned {len(domains)} result(s)")
            for d in domains[:max_results]:
                if d not in domains_found:
                    domains_found.append(d)
                    found(f"  {d}")
                    if findings:
                        findings.add_host(d)

    divider()
    if domains_found:
        success(f"reverse IP — {len(domains_found)} co-hosted domain(s) found")
        if findings:
            findings.add_vuln({
                "type": "reverse_ip",
                "url": ip,
                "detail": f"{len(domains_found)} domains on same IP",
            }, severity="INFO")
    else:
        info("no co-hosted domains discovered")

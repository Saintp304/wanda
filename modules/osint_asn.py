# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_asn.py — NEW FILE. ASN lookup via ipinfo.io.
import urllib.request
import urllib.error
import json
import socket
import ipaddress
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_asn",
    "category": "recon",
    "description": "ASN lookup — org name, ASN number, IP range, geolocation",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"RHOST": None}
REQUIRED = ["RHOST"]


def _http_json(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2",
                                                "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except Exception as e:
        return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    module("ASN LOOKUP")
    info(f"Target: {host}")

    # resolve to IP
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        try:
            ip = str(ipaddress.ip_address(host))
        except Exception:
            err(f"cannot resolve: {host}")
            return
    info(f"IP: {ip}")

    divider()
    info("querying ipinfo.io...")
    data = _http_json(f"https://ipinfo.io/{ip}/json")
    if not data:
        err("lookup failed")
        return

    # print info
    fields = ["ip", "hostname", "city", "region", "country", "loc", "org", "postal", "timezone"]
    for f in fields:
        if f in data and data[f]:
            print(f"  {C.CYAN}{f}{C.RESET}: {data[f]}")

    org = data.get("org", "")
    if org:
        # org format: "AS1234 Example ISP Inc"
        parts = org.split(" ", 1)
        asn = parts[0] if parts else "?"
        org_name = parts[1] if len(parts) > 1 else ""
        found(f"ASN: {asn}  |  Org: {org_name}")
        if findings:
            findings.add_vuln({
                "type": "asn_info",
                "url": host,
                "detail": f"ASN={asn} org={org_name} country={data.get('country', '?')}",
            }, severity="INFO")

    # reverse DNS
    try:
        hostname, aliases, ips = socket.gethostbyaddr(ip)
        info(f"reverse DNS: {hostname}")
        if aliases:
            info(f"aliases: {', '.join(aliases)}")
    except Exception:
        info("no reverse DNS")

    divider()
    success("ASN lookup complete")

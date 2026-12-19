# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/recon_dns.py — REPLACE. Records + AXFR attempt + zone transfer detection.
import socket
import subprocess
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "recon_dns",
    "category": "recon",
    "description": "DNS records + zone transfer (AXFR) attempt",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"RHOST": None, "AXFR": "yes"}
REQUIRED = ["RHOST"]


def _dig(domain, rtype, timeout=8):
    try:
        out = subprocess.check_output(
            ["dig", "+short", "+time=3", domain, rtype],
            stderr=subprocess.DEVNULL, timeout=timeout
        ).decode("utf-8", "ignore")
        skip = ("communications error", "timed out", ";;", "connection timed")
        return [l.strip() for l in out.splitlines()
                if l.strip() and not any(s in l.lower() for s in skip)]
    except FileNotFoundError:
        return []
    except Exception:
        return []


def _axfr(domain, ns):
    """Attempt AXFR against a nameserver. Returns list of records or None."""
    try:
        out = subprocess.check_output(
            ["dig", "+time=5", f"@{ns}", domain, "AXFR"],
            stderr=subprocess.DEVNULL, timeout=15
        ).decode("utf-8", "ignore")
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        # If we got more than just the SOA twice — likely transfer succeeded
        if len(lines) > 4 and "Transfer failed" not in out:
            return lines
    except Exception:
        pass
    return None


def run(options, findings=None):
    domain = options["RHOST"].strip().lower()
    do_axfr = options.get("AXFR", "yes").lower() == "yes"

    module("DNS ENUMERATION")
    info(f"Domain: {domain}")

    # A record via socket (always works)
    try:
        name, aliases, ips = socket.gethostbyname_ex(domain)
        found(f"A: {', '.join(ips)}")
        if findings:
            findings.add_host(domain)
    except Exception as e:
        warn(f"A lookup failed: {e}")
        ips = []

    # Records via dig
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV"]
    records = {}
    for rt in record_types:
        vals = _dig(domain, rt)
        records[rt] = vals
        if vals:
            for v in vals:
                found(f"{rt}: {v}")
        else:
            info(f"{rt}: (none)")

    # TXT analysis
    txts = " ".join(records.get("TXT", [])).lower()
    divider()
    info("TXT analysis:")
    if "v=spf1" in txts:
        found("  SPF record present")
    if "v=dmarc1" in txts:
        found("  DMARC present")
    if "google-site-verification" in txts:
        info("  Google site verification")
    if "ms=" in txts:
        info("  Microsoft 365 verification")
    if "facebook-domain-verification" in txts:
        info("  Facebook domain verification")
    if "atlassian" in txts or "slack" in txts:
        info("  Atlassian/Slack integration")
    if not any(t in txts for t in ("v=spf1", "v=dmarc1")):
        warn("  no SPF/DMARC — email spoofing possible")

    # NS → AXFR
    ns_list = records.get("NS", [])
    if do_axfr and ns_list:
        divider()
        info(f"AXFR attempt against {len(ns_list)} nameserver(s):")
        for ns in ns_list:
            ns_clean = ns.rstrip(".")
            lines = _axfr(domain, ns_clean)
            if lines:
                found(f"ZONE TRANSFER SUCCEEDED against {ns_clean} — {len(lines)} records")
                for l in lines[:30]:
                    emit(f"  {C.DIM}{l}{C.RESET}")
                if len(lines) > 30:
                    info(f"  ... and {len(lines) - 30} more")
                if findings:
                    findings.add_vuln({
                        "type": "dns_zone_transfer",
                        "url": f"{domain} @ {ns_clean}",
                        "detail": f"AXFR succeeded — {len(lines)} records exposed",
                    }, severity="HIGH")
                break
            else:
                info(f"  {ns_clean}: transfer refused")
    elif not ns_list:
        warn("no NS records found — skipping AXFR")

    # Common subdomain probes for interesting records
    divider()
    info("Common hosts:")
    for prefix in ("www", "mail", "smtp", "vpn", "api", "dev", "staging",
                   "test", "admin", "portal", "ftp", "ns1", "ns2"):
        host = f"{prefix}.{domain}"
        try:
            ip = socket.gethostbyname(host)
            found(f"  {host} → {ip}")
            if findings:
                findings.add_host(host)
        except Exception:
            pass

    divider()
    success("DNS enumeration complete")
# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_whois.py — NEW FILE. WHOIS lookup.
import socket
import subprocess
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_whois",
    "category": "recon",
    "description": "WHOIS lookup — domain registrant, dates, nameservers",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
}
REQUIRED = ["DOMAIN"]

WHOIS_SERVERS = [
    "whois.iana.org",
    "whois.verisign-grs.com",
    "whois.arin.net",
    "whois.ripe.net",
]


def _whois_query(domain, server="whois.verisign-grs.com", timeout=10):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((server, 43))
        s.sendall((domain + "\r\n").encode())
        data = b""
        while True:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 100000:
                    break
            except socket.timeout:
                break
        s.close()
        return data.decode("utf-8", "ignore")
    except Exception as e:
        return None


def run(options, findings=None):
    domain = options["DOMAIN"].strip().lower()
    if "://" in domain:
        import urllib.parse
        domain = urllib.parse.urlparse(domain).hostname or domain

    module("WHOIS LOOKUP")
    info(f"Domain: {domain}")

    # Try system whois first (if installed)
    try:
        out = subprocess.check_output(["whois", domain], stderr=subprocess.DEVNULL,
                                       timeout=15).decode("utf-8", "ignore")
    except FileNotFoundError:
        info("whois not installed — using raw socket")
        info("install: pkg install whois")
        out = _whois_query(domain)
    except Exception as e:
        info(f"whois failed: {e} — trying raw socket")
        out = _whois_query(domain)

    if not out:
        err("WHOIS query failed")
        return

    divider()
    # parse key fields
    patterns = {
        "registrar": r"Registrar:\s*(.+)",
        "registrant": r"Registrant Organization:\s*(.+)",
        "registrant_name": r"Registrant Name:\s*(.+)",
        "creation": r"Creation Date:\s*(.+)",
        "expiry": r"Registry Expiry Date:\s*(.+)",
        "updated": r"Updated Date:\s*(.+)",
        "nameservers": r"Name Server:\s*(.+)",
        "status": r"Domain Status:\s*(.+)",
        "emails": r"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
        "dnssec": r"DNSSEC:\s*(.+)",
    }

    info("key fields:")

    def _first_match(pat):
        m = re.search(pat, out, re.I)
        return m.group(1).strip() if m else None

    registrar = _first_match(patterns["registrar"])
    if registrar:
        print(f"  {C.CYAN}registrar{C.RESET}: {registrar}")

    creation = _first_match(patterns["creation"])
    if creation:
        print(f"  {C.CYAN}created{C.RESET}: {creation}")

    expiry = _first_match(patterns["expiry"])
    if expiry:
        print(f"  {C.CYAN}expires{C.RESET}: {expiry}")
        if findings:
            findings.add_vuln({
                "type": "whois_info",
                "url": domain,
                "detail": f"registrar={registrar or '?'} expires={expiry}",
            }, severity="INFO")

    # nameservers
    ns = re.findall(r"Name Server:\s*(.+)", out, re.I)
    if ns:
        print(f"  {C.CYAN}nameservers{C.RESET}:")
        for n in ns[:5]:
            print(f"    {n.strip()}")

    # emails
    emails = sorted(set(re.findall(patterns["emails"], out)))
    if emails:
        print(f"  {C.CYAN}emails{C.RESET}: {', '.join(emails[:5])}")

    # status
    statuses = re.findall(r"Domain Status:\s*(.+)", out, re.I)
    if statuses:
        print(f"  {C.CYAN}status{C.RESET}: {statuses[0].strip()}")

    divider()
    info("full output (first 500 chars):")
    info(out[:500])

    success("WHOIS complete")

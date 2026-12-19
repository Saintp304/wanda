# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_ssl.py — NEW FILE. SSL/TLS certificate analysis.
import socket
import ssl
import datetime
import urllib.request
import urllib.error
import json
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_ssl",
    "category": "recon",
    "description": "SSL/TLS analysis — cert details, SANs, expiry, weak protocols",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "RPORT": "443",
    "TIMEOUT": "10",
}
REQUIRED = ["RHOST"]


def _get_cert(host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cipher = ssock.cipher()
                protocol = ssock.version()
                return cert, cipher, protocol, None
    except Exception as e:
        return None, None, None, str(e)


def _get_cert_info_der(host, port, timeout):
    """Get raw DER for more detailed inspection."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert_bin = ssock.getpeercert(binary_form=True)
                return cert_bin
    except Exception:
        return None


def _parse_der_cert(der):
    """Parse DER certificate fields we can extract."""
    # Not using cryptography lib (not installed) — just use standard SSL getpeercert
    # This function would normally call openssl to parse or use cryptography
    return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    port = int(options.get("RPORT", "443"))
    timeout = int(options.get("TIMEOUT", "10"))

    module("SSL/TLS CERTIFICATE ANALYSIS")
    info(f"Target: {host}:{port}")

    cert, cipher, protocol, err_msg = _get_cert(host, port, timeout)
    if err_msg:
        err(f"TLS handshake failed: {err_msg}")
        return

    found(f"TLS connection established")
    info(f"protocol: {protocol}")
    if cipher:
        info(f"cipher: {cipher[0]}")

    if cert:
        divider()
        info("certificate details:")

        subject = cert.get("subject", [])
        for rdn in subject:
            for k, v in rdn:
                print(f"  subject {C.CYAN}{k}{C.RESET}: {v}")

        issuer = cert.get("issuer", [])
        for rdn in issuer:
            for k, v in rdn:
                print(f"  issuer  {C.CYAN}{k}{C.RESET}: {v}")

        info(f"  version: {cert.get('version', '?')}")
        info(f"  serial:  {cert.get('serialNumber', '?')}")

        # expiry check
        not_before = cert.get("notBefore", "")
        not_after = cert.get("notAfter", "")
        info(f"  notBefore: {not_before}")
        info(f"  notAfter:  {not_after}")

        if not_after:
            try:
                expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry - datetime.datetime.utcnow()).days
                if days_left < 0:
                    warn(f"  EXPIRED {abs(days_left)} days ago")
                    if findings:
                        findings.add_vuln({
                            "type": "ssl_expired",
                            "url": f"https://{host}:{port}",
                            "detail": f"cert expired {abs(days_left)} days ago",
                        }, severity="HIGH")
                elif days_left < 30:
                    warn(f"  expires in {days_left} days")
                    if findings:
                        findings.add_vuln({
                            "type": "ssl_expiring",
                            "url": f"https://{host}:{port}",
                            "detail": f"cert expires in {days_left} days",
                        }, severity="MEDIUM")
                else:
                    info(f"  expires in {days_left} days")
            except Exception:
                pass

        # SANs — very useful
        san = cert.get("subjectAltName", [])
        if san:
            divider()
            info(f"Subject Alternative Names ({len(san)}):")
            domains = set()
            for entry in san:
                if isinstance(entry, tuple) and len(entry) == 2:
                    kind, val = entry
                    if kind.lower() == "dns":
                        domains.add(val)
            for d in sorted(domains)[:30]:
                print(f"  {C.CYAN}{d}{C.RESET}")
                if findings:
                    findings.add_host(d)
            if len(domains) > 30:
                info(f"... +{len(domains) - 30} more")

            if findings:
                findings.add_vuln({
                    "type": "ssl_san",
                    "url": f"https://{host}:{port}",
                    "detail": f"{len(domains)} SAN domain(s) discovered",
                }, severity="INFO")

    # weak protocol warning
    if protocol and protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        warn(f"WEAK PROTOCOL: {protocol}")
        if findings:
            findings.add_vuln({
                "type": "ssl_weak_protocol",
                "url": f"https://{host}:{port}",
                "detail": f"server accepts {protocol}",
            }, severity="HIGH")

    divider()
    success("SSL/TLS analysis complete")

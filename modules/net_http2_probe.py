# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/net_http2_probe.py — NEW FILE. Detect HTTP/2 support (via httpx or h2).
import socket
import ssl
import re
import struct
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "net_http2_probe",
    "category": "web",
    "description": "HTTP/2 detection — via ALPN + httpx fallback",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "TIMEOUT": "10",
}
REQUIRED = ["TARGET"]


def _alpn_check(host, port):
    """Use TLS ALPN to see if server offers h2."""
    try:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                selected = tls.selected_alpn_protocol()
                return selected
    except Exception as e:
        return f"error: {e}"


def _httpx_check(url):
    """Try httpx if installed — real HTTP/2 request."""
    try:
        import httpx
        with httpx.Client(http2=True, timeout=10) as client:
            r = client.get(url)
            return {
                "http_version": r.http_version,
                "status": r.status_code,
            }
    except ImportError:
        return None
    except Exception as e:
        return {"error": str(e)}


def run(options, findings=None):
    target = options["TARGET"].strip()
    timeout = int(options.get("TIMEOUT", "10"))
    client = get_client(findings.workspace if findings else "default")

    module("HTTP/2 DETECTION")
    info(f"Target: {target}")

    # parse
    import urllib.parse
    if "://" not in target:
        target = "https://" + target
    parsed = urllib.parse.urlparse(target)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    info(f"Host: {host}  port: {port}  scheme: {parsed.scheme}")

    # 1. baseline header check
    r = client.get(target, timeout=timeout)
    if r.ok:
        server_hdr = r.headers.get("Server", "?")
        proto_hdr = r.headers.get("X-Firefox-Spdy", "")
        info(f"HTTP/{'1.1' if not proto_hdr else proto_hdr}  Server: {server_hdr}")
        if "h2" in r.headers.get("Alt-Svc", "").lower():
            found("Alt-Svc advertises h2 — HTTP/2 supported")
        if "http/2" in (r.body or "").lower() and "error" not in (r.body or "").lower():
            info("body mentions http/2")

    # 2. ALPN check
    divider()
    info("ALPN negotiation check (TLS only)")
    if parsed.scheme == "https":
        alpn = _alpn_check(host, port)
        if alpn == "h2":
            found("ALPN selected 'h2' — HTTP/2 supported")
            if findings:
                findings.add_vuln({
                    "type": "http2_supported",
                    "url": target,
                    "detail": "ALPN offers h2",
                }, severity="INFO")
        elif alpn == "http/1.1":
            info("ALPN selected 'http/1.1' — HTTP/2 not offered")
        elif alpn and alpn.startswith("error"):
            warn(f"ALPN check failed: {alpn}")
        else:
            info(f"ALPN: {alpn or 'none'}")
    else:
        info("not https — ALPN needs TLS")

    # 3. httpx check
    divider()
    info("httpx check (if installed)")
    res = _httpx_check(target)
    if res is None:
        info("httpx not installed — install: pip install httpx")
        info("for full HTTP/2 testing: pip install httpx[http2]")
    elif "error" in res:
        warn(f"httpx error: {res['error']}")
    else:
        found(f"httpx spoke: {res['http_version']}  status: {res['status']}")
        if res["http_version"] == "HTTP/2":
            if findings:
                findings.add_vuln({
                    "type": "http2_supported",
                    "url": target,
                    "detail": f"httpx confirmed {res['http_version']}",
                }, severity="INFO")

    # 4. h2c (HTTP/2 cleartext) hint
    divider()
    info("h2c check — HTTP/2 without TLS")
    if parsed.scheme == "http" or port == 80:
        info("checking http:// upgrade header")
        r2 = client.get(target, headers={"Upgrade": "h2c", "Connection": "Upgrade, HTTP2-Settings"})
        if r2.ok and r2.status == 101:
            found("h2c upgrade accepted — HTTP/2 cleartext")
        else:
            info(f"h2c upgrade status: {r2.status if r2.ok else 'error'}")

    divider()
    success("HTTP/2 detection complete")

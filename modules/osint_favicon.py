# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_favicon.py — NEW FILE. Favicon hash — Shodan-style fingerprint.
import urllib.request
import urllib.error
import hashlib
import base64
import json
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "osint_favicon",
    "category": "recon",
    "description": "Favicon hash — mmh3 hash for Shodan fingerprinting",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "FAVICON_PATH": "",   # auto-detect if empty
}
REQUIRED = ["TARGET"]

# known favicon hashes — Shodan indexes these
KNOWN_HASHES = {
    "708578229": "HackerOne",
    "-1393583458": "AWS Console",
    "-1577893087": "Grafana",
    "815670619": "GitLab",
    "-113950360": "GitHub",
    "999357577": "Jenkins",
    "-1275000721": "Jira",
    "-1405526344": "Apache Tomcat",
    "-1000400155": "Kubernetes",
    "1494733582": "phpMyAdmin",
    "1641259680": "WordPress",
    "-1242465138": "nginx",
    "-1417264277": "Elastic",
    "-1504911806": "kibana",
    "1813234358": "Prometheus",
    "-1485534012": "Splunk",
}


def _mmh3_hash(data):
    """MurmurHash3 32-bit — implemented in pure Python."""
    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    length = len(data)
    h1 = 0
    roundedEnd = (length & 0xFFFFFFFC)

    # body
    for i in range(0, roundedEnd, 4):
        k1 = (data[i] & 0xff) | ((data[i+1] & 0xff) << 8) | ((data[i+2] & 0xff) << 16) | (data[i+3] << 24)
        k1 *= c1
        k1 = (k1 << 15) | ((k1 & 0xffffffff) >> 17)
        k1 *= c2

        h1 ^= k1
        h1 = (h1 << 13) | ((h1 & 0xffffffff) >> 19)
        h1 = h1 * 5 + 0xe6546b64
        h1 &= 0xffffffff

    # tail
    k1 = 0
    val = length & 0x03
    if val == 3:
        k1 = (data[roundedEnd + 2] & 0xff) << 16
    if val in (2, 3):
        k1 |= (data[roundedEnd + 1] & 0xff) << 8
    if val in (1, 2, 3):
        k1 |= (data[roundedEnd] & 0xff)
        k1 *= c1
        k1 = (k1 << 15) | ((k1 & 0xffffffff) >> 17)
        k1 *= c2
        h1 ^= k1

    # finalization
    h1 ^= length
    h1 ^= h1 >> 16
    h1 *= 0x85ebca6b
    h1 &= 0xffffffff
    h1 ^= h1 >> 13
    h1 *= 0xc2b2ae35
    h1 &= 0xffffffff
    h1 ^= h1 >> 16

    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def _find_favicon(client, target):
    """Try to find the favicon URL."""
    r = client.get(target, timeout=10)
    if not r.ok:
        return None, None
    body = r.body or ""
    # look for link rel="icon" or "shortcut icon"
    for m in re.finditer(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]+href=["\']([^"\']+)["\']', body, re.I):
        url = m.group(1)
        if not url.startswith("http"):
            import urllib.parse
            url = urllib.parse.urljoin(target, url)
        return url, r
    # fallback
    import urllib.parse
    return urllib.parse.urljoin(target, "/favicon.ico"), r


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    favicon_path = options.get("FAVICON_PATH", "").strip()

    client = get_client(findings.workspace if findings else "default")
    module("FAVICON HASH")
    info(f"Target: {target}")

    # find favicon
    if favicon_path:
        import urllib.parse
        fav_url = urllib.parse.urljoin(target, favicon_path)
    else:
        fav_url, _ = _find_favicon(client, target)
        if not fav_url:
            err("cannot reach target")
            return

    info(f"Favicon URL: {fav_url}")

    # fetch it
    r = client.get(fav_url, timeout=10)
    if not r.ok or not r.body:
        err(f"cannot fetch favicon: {r.error if not r.ok else 'empty'}")
        return

    fav_bytes = r.body.encode("utf-8", "ignore") if isinstance(r.body, str) else r.body
    info(f"favicon size: {len(fav_bytes)} bytes")

    # base64 encode for shodan convention (line-broken every 76 chars)
    b64 = base64.b64encode(fav_bytes).decode()
    b64_lines = "\n".join(b64[i:i+76] for i in range(0, len(b64), 76))

    # hash the base64 (shodan convention)
    h = _mmh3_hash(b64_lines.encode())
    info(f"mmh3 hash: {C.BOLD}{h}{C.RESET}")

    # lookup known hashes
    if str(h) in KNOWN_HASHES:
        known = KNOWN_HASHES[str(h)]
        found(f"MATCHES KNOWN SERVICE: {known}")
    else:
        info("hash not in known list — custom/unique")

    # save finding
    if findings:
        findings.add_vuln({
            "type": "favicon_hash",
            "url": fav_url,
            "detail": f"mmh3={h}  size={len(fav_bytes)}B  md5={hashlib.md5(fav_bytes).hexdigest()}",
        }, severity="INFO")

    # additional hashes
    divider()
    info("additional fingerprints:")
    info(f"  mmh3: {h}")
    info(f"  md5:  {hashlib.md5(fav_bytes).hexdigest()}")
    info(f"  sha256: {hashlib.sha256(fav_bytes).hexdigest()[:32]}...")
    info(f"  size: {len(fav_bytes)} bytes")

    divider()
    success("favicon hash complete")
    info("usage: search shodan for: http.favicon.hash:<hash>")
    info(f"    https://www.shodan.io/search?query=http.favicon.hash%3A{h}")

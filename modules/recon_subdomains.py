# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/recon_subdomains.py — REPLACE. Multi-source: crt.sh + hackertarget + dnsdumpster.
import json
import socket
import time
import urllib.request
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from core.colors import C, emit, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "recon_subdomains",
    "category": "recon",
    "description": "Subdomain discovery — crt.sh + hackertarget + CertSpotter",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "THREADS": "20",
    "SOURCES": "crtsh,hackertarget,certspotter",
}
REQUIRED = ["RHOST"]


def _normalize(value):
    value = str(value).strip()
    if not value:
        raise ValueError("empty domain")
    if "://" not in value:
        value = "//" + value
    parsed = urlsplit(value)
    domain = (parsed.hostname or "").lower().rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]
    if not domain or "." not in domain:
        raise ValueError("invalid domain")
    return domain


def _http_get(url, timeout=25, headers=None):
    h = {"User-Agent": "Wanda/0.2", "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(500000).decode("utf-8", "ignore")
    except Exception:
        return None


def _source_crtsh(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    body = _http_get(url, timeout=30)
    if not body:
        return set()
    out = set()
    try:
        data = json.loads(body)
        if isinstance(data, list):
            for entry in data:
                names = entry.get("name_value", "").split("\n")
                for n in names:
                    n = n.strip().lower().lstrip("*.")
                    if n.endswith("." + domain) and n != domain:
                        out.add(n)
    except Exception:
        pass
    return out


def _source_hackertarget(domain):
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    body = _http_get(url, timeout=20, headers={"Accept": "text/plain"})
    if not body or "error" in body.lower():
        return set()
    out = set()
    for line in body.splitlines():
        if "," in line:
            host = line.split(",")[0].strip().lower()
            if host.endswith("." + domain):
                out.add(host)
    return out


def _source_certspotter(domain):
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    body = _http_get(url, timeout=25)
    if not body:
        return set()
    out = set()
    try:
        data = json.loads(body)
        if isinstance(data, list):
            for entry in data:
                for name in entry.get("dns_names", []):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith("." + domain) and name != domain:
                        out.add(name)
    except Exception:
        pass
    return out


SOURCES = {
    "crtsh": _source_crtsh,
    "hackertarget": _source_hackertarget,
    "certspotter": _source_certspotter,
}


def _resolve(host):
    try:
        return host, socket.gethostbyname(host)
    except Exception:
        return None


def run(options, findings=None):
    try:
        domain = _normalize(options["RHOST"])
    except ValueError as e:
        err(str(e))
        return

    try:
        threads = int(options.get("THREADS", 20))
        threads = max(1, min(60, threads))
    except Exception:
        threads = 20

    src_list = [s.strip().lower() for s in options.get("SOURCES", "").split(",") if s.strip()]
    src_list = [s for s in src_list if s in SOURCES] or list(SOURCES.keys())

    module("SUBDOMAIN RECON")
    info(f"Domain: {domain}")
    info(f"Sources: {', '.join(src_list)}")

    all_names = set()
    for src_name in src_list:
        info(f"querying {src_name}...")
        t0 = time.time()
        try:
            names = SOURCES[src_name](domain)
            dt = time.time() - t0
            info(f"  {src_name}: {len(names)} subdomains ({dt:.1f}s)")
            all_names |= names
        except Exception as e:
            warn(f"  {src_name} failed: {e}")

    if not all_names:
        warn("no subdomains found from any source")
        divider()
        return

    info(f"total unique candidates: {len(all_names)}")
    info("resolving DNS...")

    live = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(_resolve, sorted(all_names)):
            if res:
                host, ip = res
                live.append((host, ip))
                found(f"{host} → {ip}")
                if findings:
                    findings.add_host(host)

    divider()
    success(f"subdomain recon complete — {len(live)}/{len(all_names)} live")
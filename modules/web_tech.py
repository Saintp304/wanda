# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_tech.py — REPLACE. Saves URL to findings even on no-match.
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_tech",
    "category": "recon",
    "description": "Tech fingerprint — headers, HTML, cookies, JS frameworks, versions",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None}
REQUIRED = ["TARGET"]

SIGNATURES = [
    ("nginx", r"nginx(?:/(\d+\.\d+(?:\.\d+)?))?", "header"),
    ("apache", r"apache(?:/(\d+\.\d+(?:\.\d+)?))?", "header"),
    ("iis", r"microsoft-iis/(\d+\.\d+)", "header"),
    ("caddy", r"caddy(?:/(\d+\.\d+))?", "header"),
    ("lighttpd", r"lighttpd", "header"),
    ("php", r"php/(\d+\.\d+(?:\.\d+)?)", "header"),
    ("asp.net", r"asp\.net", "header"),
    ("node.js", r"node|express", "header"),
    ("python", r"python/(\d+\.\d+)", "header"),
    ("laravel", r"laravel_session|xsrf-token", "cookie"),
    ("django", r"csrfmiddlewaretoken|django", "body"),
    ("flask", r"flask", "cookie"),
    ("rails", r"rails", "header"),
    ("wordpress", r"wp-content|wp-includes|wp-json", "body"),
    ("drupal", r"drupal", "body"),
    ("joomla", r"joomla", "body"),
    ("magento", r"magento", "body"),
    ("livewire", r"wire:snapshot|wire:id", "body"),
    ("react", r"data-reactroot|__REACT", "body"),
    ("vue", r"data-v-|__vue__", "body"),
    ("angular", r"ng-version|ng-app", "body"),
    ("svelte", r"__svelte", "body"),
    ("next.js", r"_next/static", "body"),
    ("nuxt", r"__nuxt", "body"),
    ("gatsby", r"___gatsby", "body"),
    ("tailwind", r"tailwind", "body"),
    ("bootstrap", r"bootstrap[./]", "body"),
    ("jquery", r"jquery[-.]?(\d+\.\d+(?:\.\d+)?)", "body"),
    ("alpine", r"x-data|x-on:|alpine", "body"),
    ("htmx", r"hx-get|hx-post|htmx", "body"),
]

VERSION_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator",
                   "X-Runtime", "X-AspNetMvc-Version")


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target

    client = get_client(findings.workspace if findings else "default")
    module("TECH FINGERPRINT")
    info(f"Target: {target}")

    r = client.get(target)
    if not r.ok:
        err(f"failed: {r.error}")
        return

    # ALWAYS save the URL to findings first — we tested it
    if findings:
        findings.add_url(r.url)
        findings.add_host(target.replace("http://", "").replace("https://", "").split("/")[0])

    # Get response fingerprint basics
    info(f"HTTP {r.status}  |  {len(r.body)}B  |  {r.elapsed * 1000:.0f}ms")

    # Server + headers
    server = r.headers.get("Server", "")
    if server:
        info(f"Server: {server}")
    powered = r.headers.get("X-Powered-By", "")
    if powered:
        info(f"X-Powered-By: {powered}")

    # Analyze signatures
    headers_flat = " ".join(f"{k}: {v}" for k, v in r.headers.items()).lower()
    body_low = (r.body or "").lower()
    cookie_str = " ".join(v for k, v in r.headers.items() if k.lower() == "set-cookie").lower()

    detected = {}
    for name, pat, src in SIGNATURES:
        hay = {"header": headers_flat, "body": body_low, "cookie": cookie_str}.get(src, "")
        m = re.search(pat, hay, re.I)
        if m:
            version = m.group(1) if m.groups() else None
            detected[name] = version

    # explicit version extraction from headers
    header_versions = {}
    for k, v in r.headers.items():
        if k in VERSION_HEADERS:
            m = re.search(r"(\d+(?:\.\d+)+)", v)
            if m:
                header_versions[k] = (v, m.group(1))

    divider()

    if not detected and not header_versions:
        warn("no tech signatures matched")
        info("this could mean: stripped headers, custom server, or WAF in front")
        info(f"URL saved to findings so far: {r.url}")
        success(f"tech fingerprint complete — 0 technologies detected")
        return

    info("Technology detected:")
    for name, ver in sorted(detected.items()):
        v = f" {ver}" if ver else ""
        found(f"  {name}{v}")
        if findings:
            findings.add_tech(r.url, name, version=ver, confidence=0.8)

    if header_versions:
        divider()
        info("Version-leaking headers:")
        for k, (raw, ver) in header_versions.items():
            warn(f"  {k}: {raw}  → version {ver}")

    divider()
    success(f"tech fingerprint complete — {len(detected)} technolog(ies)")

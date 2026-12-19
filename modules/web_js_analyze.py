# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_js_analyze.py — NEW FILE. Creates modules/web_js_analyze.py
# Analyzes a JS file (or page's script srcs) for endpoints, secrets, URLs.
import urllib.parse
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_js_analyze",
    "category": "web",
    "description": "JS analysis — endpoints, keys, URLs, debug hooks",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,           # URL to a JS file OR a page (fetches all its script srcs)
    "MAX_FILES": "10",
    "SAVE_JS": "no",
}
REQUIRED = ["TARGET"]

URL_RE = re.compile(r'https?://[^\s"\'<>)]+', re.I)
ENDPOINT_RE = re.compile(r'["\'](/[a-zA-Z0-9_\-./]+(?:\?[a-zA-Z0-9_=&%]+)?)["\']')
API_KEY_RE = re.compile(r'(?:api[_-]?key|apikey|secret|token)["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})["\']', re.I)
AWS_KEY_RE = re.compile(r'(AKIA[0-9A-Z]{16})')
GOOGLE_API_RE = re.compile(r'(AIza[0-9A-Za-z\-_]{35})')
STRIPE_RE = re.compile(r'(sk_live_[0-9a-zA-Z]{24,})')
JWT_RE = re.compile(r'(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)')
FIREBASE_RE = re.compile(r'([a-z0-9-]+\.firebaseio\.com)')
SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)


def _fetch_scripts(client, page_url):
    r = client.get(page_url)
    if not r.ok:
        return []
    return [urllib.parse.urljoin(page_url, s) for s in SCRIPT_SRC_RE.findall(r.body or "")]


def _analyze_js(url, body, findings, workspace):
    info(f"analyzing {url}  ({len(body)}B)")

    # endpoints
    endpoints = set(ENDPOINT_RE.findall(body))
    if endpoints:
        info(f"  endpoints: {len(endpoints)}")
        for ep in sorted(endpoints)[:30]:
            print(f"    {C.CYAN}{ep}{C.RESET}")
        if findings:
            for ep in endpoints:
                findings.add_path(url, ep)

    # external URLs
    urls = set(URL_RE.findall(body))
    ext_urls = [u for u in urls if not u.startswith(url.split("/")[0])]
    if ext_urls:
        info(f"  external URLs: {len(ext_urls)}")
        for u in sorted(ext_urls)[:10]:
            print(f"    {C.DIM}{u[:100]}{C.RESET}")

    # secrets
    hits = 0
    for regex, kind in [
        (AWS_KEY_RE, "aws_key"),
        (GOOGLE_API_RE, "google_api"),
        (STRIPE_RE, "stripe_key"),
        (JWT_RE, "jwt"),
        (FIREBASE_RE, "firebase"),
    ]:
        for m in regex.finditer(body):
            found(f"  SECRET: {kind} = {m.group(1)[:40]}...")
            hits += 1
            if findings:
                findings.add_secret(kind, m.group(1), context_url=url, severity="HIGH")

    for m in API_KEY_RE.finditer(body):
        found(f"  possible API key: {m.group(1)[:30]}...")
        hits += 1
        if findings:
            findings.add_secret("api_key", m.group(1), context_url=url, severity="MEDIUM")

    # debug hooks
    if re.search(r'(debugger|console\.log|TODO|FIXME|HACK)', body):
        warn(f"  debug artifacts present (debugger/TODO/console.log)")

    return hits


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    max_files = max(1, min(50, int(options.get("MAX_FILES", "10"))))
    save_js = options.get("SAVE_JS", "no").lower() == "yes"

    client = get_client(findings.workspace if findings else "default")
    module("JS ANALYSIS")
    info(f"Target: {target}")

    # decide: is target a JS file or an HTML page?
    is_js = target.lower().split("?")[0].endswith(".js")

    if is_js:
        scripts = [target]
        info("target looks like a JS file — fetching directly")
    else:
        info("target is a page — extracting script srcs")
        scripts = _fetch_scripts(client, target)[:max_files]
        info(f"found {len(scripts)} script(s)")

    if not scripts:
        warn("no scripts to analyze")
        return

    total_hits = 0
    ws = findings.workspace if findings else "default"

    for i, s in enumerate(scripts[:max_files], 1):
        info(f"[{i}/{min(len(scripts), max_files)}] {s}")
        r = client.get(s)
        if not r.ok:
            warn(f"  fetch failed: {r.error}")
            continue
        total_hits += _analyze_js(s, r.body, findings, ws)
        if save_js:
            outdir = f"workspaces/{ws}/output/js"
            import os
            os.makedirs(outdir, exist_ok=True)
            fname = s.split("/")[-1].split("?")[0] or f"script_{i}.js"
            with open(f"{outdir}/{fname}", "w") as f:
                f.write(r.body)
            info(f"  saved: {outdir}/{fname}")

    divider()
    if total_hits:
        success(f"JS analysis complete — {total_hits} secret candidate(s)")
    else:
        info("JS analysis complete — no secrets found")
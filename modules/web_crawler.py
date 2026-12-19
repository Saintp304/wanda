# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_crawler.py — NEW FILE. Creates modules/web_crawler.py
# Crawls a target, extracts links/forms/params/JS, feeds findings.
import urllib.parse
import re
from collections import deque
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_crawler",
    "category": "web",
    "description": "Crawler — links, forms, endpoints, params, JS refs",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "MAX_PAGES": "25",
    "MAX_DEPTH": "2",
    "DELAY": "0.2",
    "SAME_HOST": "yes",
    "FIND_JS": "yes",
}
REQUIRED = ["TARGET"]

LINK_RE = re.compile(r'href=["\']([^"\'#][^"\']*)["\']', re.I)
FORM_RE = re.compile(r'<form[^>]*>.*?</form>', re.I | re.S)
ACTION_RE = re.compile(r'action=["\']([^"\']*)["\']', re.I)
INPUT_NAME_RE = re.compile(r'<input[^>]*name=["\']([^"\']+)["\']', re.I)
JS_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
INLINE_JS_RE = re.compile(r'<script(?![^>]*src)[^>]*>(.*?)</script>', re.I | re.S)


def _norm(url, base):
    try:
        u = urllib.parse.urljoin(base, url)
        p = urllib.parse.urlparse(u)
        return urllib.parse.urlunparse((p.scheme, p.netloc, p.path, "", p.query, ""))
    except Exception:
        return None


def _host(url):
    try:
        return urllib.parse.urlparse(url).hostname or ""
    except Exception:
        return ""


def _same_host(url, host):
    return _host(url) == host


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    max_pages = max(1, min(200, int(options.get("MAX_PAGES", "25"))))
    max_depth = max(0, min(5, int(options.get("MAX_DEPTH", "2"))))
    delay = float(options.get("DELAY", "0.2"))
    same_host = options.get("SAME_HOST", "yes").lower() == "yes"
    find_js = options.get("FIND_JS", "yes").lower() == "yes"

    client = get_client(findings.workspace if findings else "default")
    module("WEB CRAWLER")
    info(f"Target: {target}")
    info(f"max_pages: {max_pages}  |  max_depth: {max_depth}  |  same_host: {same_host}")

    base_host = _host(target)
    visited = set()
    queue = deque([(target, 0)])
    pages = 0
    links_found = set()
    params_found = {}
    forms_found = []
    js_files = set()

    while queue and pages < max_pages:
        url, depth = queue.popleft()
        if url in visited or depth > max_depth:
            continue
        visited.add(url)
        pages += 1

        r = client.get(url)
        if not r.ok:
            continue
        info(f"[{pages}/{max_pages}] {url}  ({r.status}, {len(r.body)}B)")

        # links
        for m in LINK_RE.finditer(r.body or ""):
            nxt = _norm(m.group(1), url)
            if not nxt:
                continue
            if same_host and not _same_host(nxt, base_host):
                continue
            links_found.add(nxt)
            if nxt not in visited and depth < max_depth:
                queue.append((nxt, depth + 1))

        # params from links
        parsed = urllib.parse.urlparse(url)
        for k in urllib.parse.parse_qs(parsed.query, keep_blank_values=True):
            params_found.setdefault(k, set()).add(url)

        # forms
        for m in FORM_RE.finditer(r.body or ""):
            form_html = m.group(0)
            a = ACTION_RE.search(form_html)
            action = _norm(a.group(1), url) if a else url
            field_names = INPUT_NAME_RE.findall(form_html)
            forms_found.append({"page": url, "action": action, "fields": field_names[:10]})
            for fname in field_names:
                params_found.setdefault(fname, set()).add(action)

        # JS files
        if find_js:
            for m in JS_RE.finditer(r.body or ""):
                js_url = _norm(m.group(1), url)
                if js_url:
                    js_files.add(js_url)

    divider()
    info(f"crawl complete: {pages} page(s), {len(links_found)} link(s), {len(js_files)} JS file(s)")

    if findings:
        for u in links_found:
            findings.add_url(u)
        for page in visited:
            findings.add_path(target, page)

    divider()
    info("Interesting params:")
    interesting_kw = ("id", "url", "path", "file", "page", "view", "next",
                      "redirect", "return", "q", "query", "search", "cmd",
                      "exec", "debug", "token", "key", "api")
    for pname, urls in sorted(params_found.items())[:30]:
        low = pname.lower()
        if any(k in low for k in interesting_kw):
            warn(f"  {pname}  ({len(urls)} url(s))")
        else:
            print(f"  {C.DIM}{pname}  ({len(urls)} url(s)){C.RESET}")

    if forms_found:
        divider()
        info(f"forms ({len(forms_found)}):")
        for f in forms_found[:15]:
            print(f"  {C.CYAN}{f['action']}{C.RESET}  fields={', '.join(f['fields'])}")

    if js_files:
        divider()
        info(f"JS files ({len(js_files)}):")
        for j in sorted(js_files)[:20]:
            print(f"  {C.CYAN}{j}{C.RESET}")

    if findings and js_files:
        findings.add_vuln({
            "type": "crawler_js_files",
            "url": target,
            "detail": f"{len(js_files)} JS files discovered",
        }, severity="INFO")

    divider()
    success("crawl complete")
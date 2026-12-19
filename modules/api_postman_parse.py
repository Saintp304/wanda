# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_postman_parse.py — NEW FILE. Parse Postman collections.
import json
import os
import urllib.parse
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_postman_parse",
    "category": "web",
    "description": "Postman collection parsing — extract URLs + fuzz endpoints",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "FILE": "",              # path to postman_collection.json
    "TARGET": "",            # override base URL
    "TEST_ENDPOINTS": "yes",
    "DELAY": "0.3",
}
REQUIRED = ["FILE"]


def _extract_urls(items, base_url="", urls=None):
    """Recursively extract URLs from Postman collection."""
    if urls is None:
        urls = []
    for item in items:
        if "request" in item:
            req = item["request"]
            url = req.get("url", {})
            if isinstance(url, str):
                raw = url
            elif isinstance(url, dict):
                raw = url.get("raw", "")
            else:
                raw = ""
            if raw:
                urls.append(raw)
        if "item" in item:
            _extract_urls(item["item"], base_url, urls)
    return urls


def run(options, findings=None):
    file_path = os.path.expanduser(options["FILE"].strip())
    target_opt = options.get("TARGET", "").strip()
    test_endpoints = options.get("TEST_ENDPOINTS", "yes").lower() == "yes"
    delay = float(options.get("DELAY", "0.3"))

    client = get_client(findings.workspace if findings else "default")
    module("POSTMAN COLLECTION PARSE")
    info(f"File: {file_path}")

    if not os.path.isfile(file_path):
        err(f"file not found: {file_path}")
        return

    try:
        with open(file_path) as f:
            data = json.load(f)
    except Exception as e:
        err(f"JSON parse error: {e}")
        return

    # handle both formats
    info(f"collection: {data.get('info', {}).get('name', '?')}")

    urls = _extract_urls(data.get("item", []))
    info(f"extracted {len(urls)} URL(s)")

    if not urls:
        warn("no URLs found in collection")
        return

    divider()
    info("URLs in collection:")
    base_from_file = None
    for u in urls[:30]:
        # try to extract base
        parsed = urllib.parse.urlparse(u)
        print(f"  {C.CYAN}{u[:120]}{C.RESET}")
        if not base_from_file and parsed.scheme:
            base_from_file = f"{parsed.scheme}://{parsed.netloc}"

    if len(urls) > 30:
        info(f"... +{len(urls) - 30} more")

    # determine base URL for testing
    base = target_opt or base_from_file
    if not base:
        info("no base URL — cannot test")
        return

    info(f"base URL: {base}")

    if test_endpoints:
        divider()
        info("testing endpoints...")
        hits = 0
        for url in urls[:50]:
            # replace base with target if different
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme and parsed.netloc:
                path = parsed.path + ("?" + parsed.query if parsed.query else "")
                test_url = base + path
            else:
                test_url = base + (url if url.startswith("/") else "/" + url)

            try:
                r = client.get(test_url, timeout=10)
                if r.ok and r.status in (200, 201, 202, 204):
                    found(f"  {r.status} {test_url[:80]}")
                    hits += 1
                    if findings:
                        findings.add_url(test_url)
                elif r.ok and r.status == 401:
                    info(f"  401 {test_url[:80]}")
                elif r.ok and r.status == 403:
                    info(f"  403 {test_url[:80]}")
            except Exception:
                pass
            time.sleep(delay)

        divider()
        success(f"Postman parse complete — {hits}/{min(len(urls), 50)} endpoint(s) accessible")
    else:
        divider()
        success("Postman parse complete — endpoints listed, no test")

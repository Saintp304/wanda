# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_wayback.py — NEW FILE. Wayback Machine URL discovery.
import urllib.request
import urllib.error
import json
import urllib.parse
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_wayback",
    "category": "recon",
    "description": "Wayback Machine — historical URLs, params, endpoints",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "MAX_URLS": "500",
    "SHOW_INTERESTING": "yes",
    "SAVE_OUTPUT": "yes",
}
REQUIRED = ["DOMAIN"]

WAYBACK_API = "https://web.archive.org/cdx/search/cdx"

INTERESTING_PATTERNS = [
    r"\.php", r"\.asp", r"\.aspx", r"\.jsp", r"\.cgi",
    r"api/", r"/api", r"\.json", r"\.xml",
    r"\.env", r"\.git", r"\.bak", r"\.old",
    r"\.zip", r"\.tar", r"\.sql", r"\.log",
    r"\.swp", r"\.orig", r"\.save",
    r"password", r"admin", r"login", r"token",
    r"secret", r"key", r"debug", r"test",
    r"upload", r"file", r"download",
]


def _wayback_urls(domain, max_urls, retries=2):
    params = {
        "url": f"*.{domain}/*",
        "output": "json",
        "fl": "original,timestamp,statuscode,mimetype",
        "collapse": "urlkey",
        "filter": "statuscode:200",
        "limit": max_urls,
    }
    url = f"{WAYBACK_API}?{urllib.parse.urlencode(params)}"
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = json.loads(r.read().decode("utf-8", "ignore"))
                return data
        except urllib.error.HTTPError as e:
            if e.code in (429, 503):
                info(f"wayback rate limited, retrying...")
                time.sleep(5 * (attempt + 1))
                continue
            return None
        except Exception as e:
            if attempt < retries - 1:
                time.sleep(2)
                continue
            return None
    return None


def run(options, findings=None):
    domain = options["DOMAIN"].strip()
    max_urls = int(options.get("MAX_URLS", "500"))
    save_output = options.get("SAVE_OUTPUT", "yes").lower() == "yes"

    module("WAYBACK MACHINE")
    info(f"Domain: {domain}")
    info(f"Max URLs: {max_urls}")

    divider()
    info("querying web.archive.org...")
    data = _wayback_urls(domain, max_urls)
    if not data:
        err("wayback API failed")
        return

    # data is list of [original, timestamp, statuscode, mimetype]
    if not isinstance(data, list) or len(data) < 2:
        info("no wayback records")
        return

    # first row is header if using json output
    urls = []
    for row in data[1:]:
        if isinstance(row, list) and len(row) >= 4:
            urls.append({
                "url": row[0],
                "timestamp": row[1],
                "status": row[2],
                "mimetype": row[3],
            })

    info(f"found {len(urls)} historical URL(s)")

    # extract unique URLs
    unique_urls = sorted(set(u["url"] for u in urls))
    info(f"unique URLs: {len(unique_urls)}")

    # analyze
    interesting = []
    seen_paths = set()
    for u in unique_urls:
        try:
            p = urllib.parse.urlparse(u)
            path = p.path
            if path in seen_paths:
                continue
            seen_paths.add(path)
            low = u.lower()
            if any(re.search(pat, low) for pat in INTERESTING_PATTERNS):
                interesting.append(u)
        except Exception:
            pass

    divider()
    info(f"interesting URLs: {len(interesting)}")
    for u in interesting[:30]:
        print(f"  {C.CYAN}{u[:120]}{C.RESET}")
    if len(interesting) > 30:
        info(f"... +{len(interesting) - 30} more")

    # save to file
    if save_output:
        ws = findings.workspace if findings else "default"
        import os
        outdir = f"workspaces/{ws}/output"
        os.makedirs(outdir, exist_ok=True)
        path = f"{outdir}/wayback_{domain}_{int(time.time())}.txt"
        with open(path, "w") as f:
            f.write("\n".join(unique_urls))
        info(f"saved: {path}")

    if findings:
        for u in interesting[:50]:
            findings.add_url(u)
        findings.add_vuln({
            "type": "wayback_discovery",
            "url": f"https://web.archive.org/web/*/{domain}/*",
            "detail": f"{len(unique_urls)} historical URLs, {len(interesting)} interesting",
        }, severity="INFO")

    divider()
    success("wayback complete")
    info(f"note: {len(unique_urls)} total URLs discovered from archives")

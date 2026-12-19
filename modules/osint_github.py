# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_github.py — NEW FILE. GitHub dorking for secrets.
import urllib.request
import urllib.error
import json
import urllib.parse
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_github",
    "category": "recon",
    "description": "GitHub dorking — search for leaked secrets (needs token)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "TOKEN": "",           # GitHub API token (optional but helpful)
    "SEARCH_CODE": "yes",
    "MAX_RESULTS": "10",
}
REQUIRED = ["DOMAIN"]

# GitHub code search API: https://api.github.com/search/code
# Needs authentication — unauthenticated limit is very low
SEARCH_QUERIES = [
    "{domain} password",
    "{domain} api_key",
    "{domain} apikey",
    "{domain} secret",
    "{domain} token",
    "{domain} .env",
    "{domain} backup",
    "{domain} aws",
    "{domain} internal",
    "{domain} private",
    "{domain} config",
    "{domain} database",
    "{domain} credential",
    "{domain} private_key",
    "{domain} config.json",
]

SECRET_PATTERNS = [
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("google_api", r"AIza[0-9A-Za-z\-_]{35}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9_]{30,}"),
    ("stripe_live", r"sk_live_[0-9a-zA-Z]{24,}"),
    ("stripe_test", r"sk_test_[0-9a-zA-Z]{24,}"),
    ("slack_token", r"xox[baprs]-[0-9a-zA-Z\-]+"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
    ("private_key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("mongodb_uri", r"mongodb(?:\+srv)?://[^\s\"']+"),
    ("postgres_uri", r"postgres(?:ql)?://[^\s\"']+"),
]


def _github_search(query, token, page=1):
    q = urllib.parse.quote(query)
    url = f"https://api.github.com/search/code?q={q}&per_page=30&page={page}"
    headers = {
        "User-Agent": "Wanda/0.2",
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"_error": "auth failed — set TOKEN=<github_token>"}
        if e.code == 403:
            return {"_error": "rate limited — add TOKEN or wait"}
        return {"_error": f"HTTP {e.code}"}
    except Exception as e:
        return {"_error": str(e)}


def run(options, findings=None):
    domain = options["DOMAIN"].strip()
    token = options.get("TOKEN", "").strip()
    max_results = int(options.get("MAX_RESULTS", "10"))

    module("GITHUB DORKING")
    info(f"Domain: {domain}")
    info(f"Token: {'yes' if token else 'no (limited — 10 queries/min)'}")

    if not token:
        warn("no TOKEN — GitHub rate-limits unauth queries heavily")
        info("tip: create github token (no scopes needed) and set TOKEN=ghp_...")

    divider()
    total_hits = 0
    for query_tpl in SEARCH_QUERIES:
        query = query_tpl.replace("{domain}", domain)
        info(f"searching: {query}")
        result = _github_search(query, token)
        if "_error" in result:
            warn(f"  error: {result['_error']}")
            if "rate" in result["_error"].lower():
                info("  stopping — rate limited")
                break
            continue

        items = result.get("items", [])[:max_results]
        if not items:
            info(f"  no results")
            continue

        for item in items:
            repo = item.get("repository", {}).get("full_name", "?")
            path = item.get("path", "?")
            html_url = item.get("html_url", "")
            found(f"  {repo}:{path}")
            if findings:
                findings.add_vuln({
                    "type": "github_leak",
                    "url": html_url,
                    "detail": f"query: {query} — file: {repo}/{path}",
                }, severity="MEDIUM")
                # add URL
                findings.add_url(html_url)
            total_hits += 1
            if total_hits >= max_results:
                break
        if total_hits >= max_results:
            break
        time.sleep(2)  # rate limit safe

    divider()
    if total_hits:
        success(f"GitHub dorking — {total_hits} result(s)")
        info("next: review each result on github.com — check for real secrets")
    else:
        info("no GitHub results found")

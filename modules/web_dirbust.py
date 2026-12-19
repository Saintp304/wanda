# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_dirbust.py — REPLACE. Auto-expands bases from findings, adds discovered paths back.
import urllib.parse
import time
import re
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_dirbust",
    "category": "web",
    "description": "Dir brute — auto-expands bases from findings, feeds paths back",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "WORDLIST": "",
    "THREADS": "10",
    "DELAY": "0.1",
    "EXTENSIONS": ".php,.bak,.zip,.txt,.json,.sql",
    "MIN_SIZE": "50",
    "SHOW_PROTECTED": "no",
    "EXPAND": "yes",
}
REQUIRED = ["TARGET"]

BUILTIN = [
    "admin", "admin/", "login", "signin", "register", "panel", "dashboard",
    "backend", "api", "api/v1", "api/v2", "graphql", "swagger.json",
    "openapi.json", "telescope", "horizon", "nova", "livewire", "ignition",
    "_debugbar", "phpunit", ".env", ".env.bak", "composer.json", "artisan",
    "index.php", "wp-admin", "wp-login.php", "wp-json", "wp-config.php",
    ".git/config", ".git/HEAD", ".svn/entries", ".aws/credentials",
    "backup.zip", "backup.sql", "www.zip", "db.sql", "uploads/", "files/",
    "static/", "tmp/", "logs/", "private/", "robots.txt", "sitemap.xml",
    "security.txt", "README.md", ".well-known/security.txt", "health",
]
CRITICAL = {".env", ".git/config", ".aws/credentials", "backup.zip",
            "backup.sql", "www.zip", "db.sql", "wp-config.php.bak",
            "storage/logs/laravel.log"}

WAF_HINTS = ("cloudflare", "hcdn", "akamai", "fastly", "sucuri", "incapsula")


def _is_waf(headers):
    if not headers:
        return False
    server = (headers.get("Server") or "").lower()
    return any(h in server for h in WAF_HINTS)


def run(options, findings=None):
    given = options["TARGET"].strip()
    threads = max(1, min(30, int(options.get("THREADS", "10"))))
    delay = float(options.get("DELAY", "0.1"))
    wordlist = options.get("WORDLIST", "").strip()
    exts = [e.strip() for e in options.get("EXTENSIONS", "").split(",") if e.strip()]
    min_size = int(options.get("MIN_SIZE", "50"))
    show_protected = options.get("SHOW_PROTECTED", "no").lower() == "yes"
    expand = options.get("EXPAND", "yes").lower() == "yes"

    client = get_client(findings.workspace if findings else "default")
    module("DIRECTORY BRUTE FORCE")
    info(f"Input: {given}")

    # build base list
    if expand and findings:
        base_urls = set()
        for u in findings.expand_targets(given, mode="urls")[:20]:
            p = urllib.parse.urlparse(u)
            base_urls.add(f"{p.scheme}://{p.netloc}")
        base_urls = sorted(base_urls)
        info(f"findings expansion: {len(base_urls)} base(s): {', '.join(base_urls[:5])}")
    else:
        if "://" not in given:
            given = "http://" + given
        p = urllib.parse.urlparse(given)
        base_urls = [f"{p.scheme}://{p.netloc}"]
        info(f"base: {base_urls[0]}")

    # wordlist
    if wordlist:
        try:
            with open(wordlist) as f:
                paths = [l.strip() for l in f if l.strip() and not l.startswith("#")]
            info(f"wordlist: {len(paths)} paths")
        except Exception as e:
            warn(f"wordlist error: {e} — using builtin")
            paths = list(BUILTIN)
    else:
        paths = list(BUILTIN)
        info(f"builtin: {len(paths)} paths")

    if exts:
        extras = []
        for p in paths:
            if "." not in p and not p.endswith("/"):
                for ext in exts:
                    extras.append(p + ext)
        paths += extras

    hits = 0
    for base in base_urls[:10]:
        info(f"scanning {base}...")
        base_r = client.get(base)
        waf = _is_waf(base_r.headers) if base_r.ok else False
        if waf:
            warn(f"  WAF detected: {base_r.headers.get('Server', '?')}")

        def _one(path):
            url = base + "/" + path.lstrip("/")
            r = client.get(url)
            if not r.ok or r.status is None:
                return None
            if r.status == 200:
                size = len(r.body.encode("utf-8", "ignore"))
                if size < min_size:
                    return None
                if path in CRITICAL:
                    print(f"{C.RED}[-]{C.RESET} 200 {url} ({size}B) ← CRITICAL")
                    if findings:
                        findings.add_path(base, "/" + path.lstrip("/"))
                        findings.add_exposed({"url": url, "status": 200, "path": path, "size": size})
                        findings.add_vuln({
                            "type": "critical_file_exposed",
                            "url": url,
                            "detail": f"{path} accessible ({size}B)",
                        }, severity="CRITICAL")
                    return "hit"
                print(f"{C.GREEN}[+]{C.RESET} 200 {url} ({size}B)")
                if findings:
                    findings.add_path(base, "/" + path.lstrip("/"))
                return "hit"
            if r.status == 403 and waf and not show_protected:
                return "waf"
            if r.status in (401, 403):
                if show_protected:
                    print(f"{C.YELLOW}[!]{C.RESET} {r.status} {url}")
                if findings:
                    findings.add_path(base, "/" + path.lstrip("/"))
                return "prot"
            return None

        with ThreadPoolExecutor(max_workers=threads) as ex:
            for res in ex.map(_one, paths):
                if res == "hit":
                    hits += 1

    divider()
    success(f"dirbust complete — {hits} hit(s) across {min(len(base_urls), 10)} base(s)")
# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_exposed_files.py — REPLACE. More paths, GET-only, header hints, size filter.
import time
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_exposed_files",
    "category": "web",
    "description": "Exposed sensitive files — .env, .git, backups, config",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "THREADS": "20",
    "DELAY": "0.05",
}
REQUIRED = ["TARGET"]

PATHS = [
    "/.env", "/.env.bak", "/.env.local", "/.env.production", "/.env.dev",
    "/.git/config", "/.git/HEAD", "/.git/logs/HEAD", "/.git/index",
    "/.svn/entries", "/.hg/hgrc",
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/www.zip",
    "/site.zip", "/app.zip", "/db.sql", "/dump.sql", "/database.sql",
    "/config.php.bak", "/config.php~", "/config.php.old",
    "/web.config", "/phpinfo.php", "/info.php",
    "/robots.txt", "/sitemap.xml", "/.htaccess", "/.DS_Store",
    "/composer.json", "/package.json", "/package-lock.json",
    "/.aws/credentials", "/.aws/config",
    "/.docker/config.json", "/docker-compose.yml", "/Dockerfile",
    "/wp-config.php.bak", "/wp-config.php~",
    "/storage/logs/laravel.log", "/storage/framework/sessions",
    "/var/log/laravel.log", "/logs/access.log", "/logs/error.log",
    "/api/swagger.json", "/swagger.json", "/openapi.json",
    "/.well-known/security.txt",
    "/config.yml", "/config.yaml", "/secrets.yml", "/secrets.json",
    "/.vscode/settings.json", "/.idea/workspace.xml",
    "/admin/", "/administrator/", "/login", "/phpmyadmin/", "/pma/",
]

CRITICAL = {
    "/.env", "/.env.bak", "/.git/config", "/.aws/credentials",
    "/backup.zip", "/backup.tar.gz", "/www.zip", "/db.sql",
    "/config.php.bak", "/wp-config.php.bak", "/storage/logs/laravel.log",
    "/secrets.json", "/secrets.yml", "/.docker/config.json",
}


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    target = target.rstrip("/")
    threads = max(1, min(50, int(options.get("THREADS", "20"))))
    delay = float(options.get("DELAY", "0.05"))

    client = get_client(findings.workspace if findings else "default")
    module("EXPOSED SENSITIVE FILES")
    info(f"Target: {target}")
    info(f"Threads: {threads}  |  Probing {len(PATHS)} paths")

    hits = 0

    def _probe(path):
        if delay:
            time.sleep(delay / threads)
        url = target + path
        r = client.get(url)
        if not r.ok:
            return None
        if r.status == 200:
            size = len(r.body.encode("utf-8", "ignore"))
            if size < 10:
                return None
            if path in CRITICAL:
                print(f"{C.RED}[-]{C.RESET} 200 {url}  ({size}B)  ← CRITICAL")
                if findings:
                    findings.add_path(target, path)
                    findings.add_exposed({"url": url, "status": 200, "path": path, "size": size})
                    findings.add_vuln({
                        "type": "critical_file_exposed",
                        "url": url,
                        "detail": f"{path} accessible ({size}B)",
                    }, severity="CRITICAL")
                return "hit"
            print(f"{C.GREEN}[+]{C.RESET} 200 {url}  ({size}B)")
            if findings:
                findings.add_path(target, path)
                findings.add_exposed({"url": url, "status": 200, "path": path, "size": size})
            return "hit"
        if r.status in (401, 403):
            print(f"{C.YELLOW}[!]{C.RESET} {r.status} {url}  (exists, protected)")
            if findings:
                findings.add_path(target, path)
            return "protected"
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(_probe, PATHS):
            if res == "hit":
                hits += 1

    divider()
    if hits:
        success(f"exposed files scan complete — {hits} hit(s)")
    else:
        info("exposed files scan complete — no hits")
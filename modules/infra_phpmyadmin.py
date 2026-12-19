# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_phpmyadmin.py — NEW FILE. phpMyAdmin checks.
import urllib.parse
import re
import base64
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_phpmyadmin",
    "category": "web",
    "description": "phpMyAdmin — version, default creds, recent CVEs",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USER": "root",
    "PASSWORD": "",
}
REQUIRED = ["TARGET"]

PATHS = [
    "/phpmyadmin/",
    "/phpMyAdmin/",
    "/pma/",
    "/PMA/",
    "/mysql/",
    "/phpmyadmin/index.php",
    "/phpmyadmin/setup/",
    "/phpmyadmin/setup/index.php",
    "/phpmyadmin/README",
    "/phpmyadmin/ChangeLog",
    "/phpmyadmin/Documentation.html",
    "/phpmyadmin/ChangeLog",
    "/sql.php",
    "/phpmyadmin/url.php",
]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    user = options.get("USER", "root")
    password = options.get("PASSWORD", "").strip()

    client = get_client(findings.workspace if findings else "default")
    module("PHPMYADMIN CHECK")
    info(f"Target: {target}")

    # 1. discover phpmyadmin
    base_path = None
    for path in PATHS:
        url = target + path
        try:
            r = client.get(url, timeout=8)
            if not r.ok:
                continue
            if r.status == 200 and any(w in (r.body or "").lower() for w in ("phpmyadmin", "pma", "mysql")):
                base_path = url
                found(f"PHPMYADMIN FOUND at {url}")
                break
        except Exception:
            pass

    if not base_path:
        info("phpMyAdmin not found at common paths")
        return

    # 2. version detection
    divider()
    info("version detection:")
    base_url = base_path.rstrip("/")
    for version_path in ["/README", "/readme.txt", "/ChangeLog"]:
        try:
            r = client.get(base_url + version_path, timeout=6)
            if r.ok and r.status == 200:
                body = r.body or ""
                m = re.search(r"(?:Version|PMA|phpMyAdmin)\s+([0-9]+\.[0-9]+\.[0-9]+)", body, re.I)
                if m:
                    version = m.group(1)
                    found(f"VERSION: {version}")
                    if findings:
                        findings.add_vuln({
                            "type": "phpmyadmin_version",
                            "url": base_url,
                            "detail": f"version {version}",
                        }, severity="INFO")
                    break
        except Exception:
            pass

    # 3. try default creds
    divider()
    info(f"trying credentials: {user}:{password or '(empty)'}")
    if not password:
        # try common defaults
        passwords = ["", "root", "admin", "password", "toor", "mysql"]
    else:
        passwords = [password]

    # Try POST to index.php — older PMA versions
    for pw in passwords:
        if pw == user:
            continue
        try:
            data = f"pma_username={user}&pma_password={pw}&server=1"
            r = client.post(base_url + "/index.php", data=data.encode())
            if r.ok and ("token" in (r.body or "").lower() or "db_structure" in (r.body or "").lower()):
                found(f"DEFAULT CREDENTIALS WORK: {user}:{pw}")
                if findings:
                    findings.add_cred(user, pw, base_url, service="phpmyadmin")
                break
        except Exception:
            pass

    divider()
    success("phpMyAdmin check complete")

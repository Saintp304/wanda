# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_username.py — NEW FILE. Username search across sites.
import urllib.request
import urllib.error
import json
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_username",
    "category": "recon",
    "description": "Username search — check presence across 20+ sites",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "USERNAME": "",
    "TIMEOUT": "10",
    "THREADS": "10",
}
REQUIRED = ["USERNAME"]

# Sites to check — each is (name, url template, expected-status-or-text)
SITES = [
    ("github", "https://github.com/{u}", "200"),
    ("twitter", "https://twitter.com/{u}", "200"),
    ("instagram", "https://instagram.com/{u}", "200"),
    ("facebook", "https://facebook.com/{u}", "200"),
    ("reddit", "https://reddit.com/user/{u}", "200"),
    ("youtube", "https://youtube.com/@{u}", "200"),
    ("twitch", "https://twitch.tv/{u}", "200"),
    ("tiktok", "https://tiktok.com/@{u}", "200"),
    ("linkedin", "https://linkedin.com/in/{u}", "200"),
    ("pinterest", "https://pinterest.com/{u}", "200"),
    ("medium", "https://medium.com/@{u}", "200"),
    ("devto", "https://dev.to/{u}", "200"),
    ("gitlab", "https://gitlab.com/{u}", "200"),
    ("bitbucket", "https://bitbucket.org/{u}", "200"),
    ("stackoverflow", "https://stackoverflow.com/users/{u}", "200"),
    ("steam", "https://steamcommunity.com/id/{u}", "200"),
    ("telegram", "https://t.me/{u}", "200"),
    ("discord", "https://discord.com/users/{u}", "200"),
    ("keybase", "https://keybase.io/{u}", "200"),
    ("hackerone", "https://hackerone.com/{u}", "200"),
    ("bugcrowd", "https://bugcrowd.com/{u}", "200"),
    ("psnprofiles", "https://psnprofiles.com/{u}", "200"),
    ("roblox", "https://www.roblox.com/user.aspx?username={u}", "200"),
    ("replit", "https://replit.com/@{u}", "200"),
]


def _check_site(site_tuple, username, timeout):
    name, url_tpl, expected = site_tuple
    url = url_tpl.format(u=username)
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (compatible; Wanda-OSINT/1.0)",
            "Accept": "text/html",
        })
        with urllib.request.urlopen(req, timeout=timeout) as r:
            # If status is 200 (not 404) and response is not a "not found" page
            body = r.read(30000).decode("utf-8", "ignore").lower()
            # common not-found markers
            not_found = ["not found", "404", "doesn't exist", "does not exist",
                         "page not found", "user not found", "no longer available"]
            if r.status == 200 and not any(m in body for m in not_found):
                return {"site": name, "url": url, "status": r.status, "found": True}
    except urllib.error.HTTPError as e:
        if e.code == 200:
            return {"site": name, "url": url, "status": e.code, "found": True}
    except Exception:
        pass
    return {"site": name, "url": url, "found": False}


def run(options, findings=None):
    username = options["USERNAME"].strip()
    timeout = int(options.get("TIMEOUT", "10"))
    threads = int(options.get("THREADS", "10"))

    module("USERNAME SEARCH")
    info(f"Username: {username}")
    info(f"Checking {len(SITES)} sites")

    divider()
    hits = 0
    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(lambda s: _check_site(s, username, timeout), SITES):
            if res["found"]:
                found(f"  {res['site']:15} {res['url']}")
                hits += 1
                if findings:
                    findings.add_url(res["url"])
                    findings.add_vuln({
                        "type": "username_found",
                        "url": res["url"],
                        "detail": f"user {username} found on {res['site']}",
                    }, severity="INFO")

    divider()
    if hits:
        success(f"found {hits}/{len(SITES)} — user exists on {hits} site(s)")
    else:
        info(f"username '{username}' not found on {len(SITES)} sites")

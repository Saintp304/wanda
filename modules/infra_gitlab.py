# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_gitlab.py — NEW FILE. GitLab checks.
import urllib.parse
import json
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_gitlab",
    "category": "web",
    "description": "GitLab — version, users, public projects, signup",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "TOKEN": "",
}
REQUIRED = ["TARGET"]

PATHS = [
    ("/api/v4/version", "version (public)"),
    ("/api/v4/users", "users list"),
    ("/api/v4/projects", "projects list"),
    ("/api/v4/groups", "groups list"),
    ("/api/v4/jobs", "jobs"),
    ("/api/v4/runners", "runners"),
    ("/api/v4/application/settings", "app settings"),
    ("/api/v4/metadata", "metadata"),
    ("/explore", "explore page"),
    ("/explore/projects", "public projects"),
    ("/explore/groups", "public groups"),
    ("/explore/users", "public users"),
    ("/users/sign_up", "registration"),
    ("/admin", "admin panel"),
    ("/-/health", "health endpoint"),
    ("/-/readiness", "readiness"),
]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    token = options.get("TOKEN", "").strip()

    client = get_client(findings.workspace if findings else "default")
    module("GITLAB CHECK")
    info(f"Target: {target}")

    headers = {}
    if token:
        headers["PRIVATE-TOKEN"] = token
        info("using PRIVATE-TOKEN")
        info("private-token must be accessible without auth")
    elif False:
        pass
    if token:
        headers["Authorization"] = f"Bearer {token}"

    # detect GitLab
    r0 = client.get(target, timeout=10)
    if not r0.ok:
        err(f"cannot reach: {r0.error}")
        return
    low = (r0.body or "").lower()
    is_gitlab = "gitlab" in low or "gitlab" in (r0.headers.get("Server", "") or "").lower()
    if not is_gitlab:
        info("does not appear to be GitLab (no gitlab strings found)")
        # still test API

    divider()
    info("checking public endpoints:")

    hits = 0
    for path, desc in PATHS:
        url = target + path
        try:
            r = client.get(url, headers=headers, timeout=8)
            if not r.ok:
                continue
            if r.status == 200:
                found(f"  ACCESSIBLE: {path}  ({desc})")
                hits += 1
                if path == "/api/v4/users" or path == "/api/v4/projects":
                    try:
                        data = json.loads(r.body)
                        if isinstance(data, list):
                            info(f"    {len(data)} item(s)")
                            for item in data[:3]:
                                name = item.get("username") or item.get("path_with_namespace") or item.get("name", "?")
                                print(f"      {C.CYAN}{name}{C.RESET}")
                    except Exception:
                        pass
                if path == "/users/sign_up":
                    found(f"  SIGNUP IS ENABLED — accounts can be created")
                    if findings:
                        findings.add_vuln({
                            "type": "gitlab_signup_enabled",
                            "url": url,
                            "detail": "self-registration open",
                        }, severity="MEDIUM")
                if path == "/admin":
                    found(f"  ADMIN PANEL EXPOSED")
                    if findings:
                        findings.add_vuln({
                            "type": "gitlab_admin_exposed",
                            "url": url,
                            "detail": "admin panel accessible",
                        }, severity="HIGH")
                if findings:
                    findings.add_vuln({
                        "type": "gitlab_path_accessible",
                        "url": url,
                        "detail": desc,
                    }, severity="INFO")
            elif r.status == 401:
                info(f"  {path}: 401 (auth required)")
            elif r.status == 403:
                info(f"  {path}: 403 (forbidden)")
        except Exception:
            pass

    divider()
    success(f"GitLab check complete — {hits} accessible path(s)")

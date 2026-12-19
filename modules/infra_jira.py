# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_jira.py — NEW FILE. Jira checks.
import urllib.parse
import json
import base64
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_jira",
    "category": "web",
    "description": "Jira — version, unauth access, users, projects, signup",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USER": "",
    "PASSWORD": "",
}
REQUIRED = ["TARGET"]

PATHS = [
    ("/", "homepage"),
    ("/rest/api/2/serverInfo", "server info"),
    ("/rest/api/2/myself", "current user"),
    ("/rest/api/2/project", "projects"),
    ("/rest/api/2/user/search?username=admin", "user search"),
    ("/rest/api/latest/serverInfo", "latest server info"),
    ("/secure/Dashboard.jspa", "dashboard"),
    ("/secure/admin/", "admin panel"),
    ("/secure/ViewUserHover.jspa", "user hover"),
    ("/servicedesk/customer/portal", "service desk"),
    ("/rest/auth/1/session", "session"),
    ("/rest/api/2/applicationrole", "application roles"),
    ("/plugins/servlet/", "plugins servlet"),
    ("/secure/QueryComponent!Default.jspa", "QueryComponent JSPa"),
]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    user = options.get("USER", "").strip()
    password = options.get("PASSWORD", "").strip()

    client = get_client(findings.workspace if findings else "default")
    module("JIRA CHECK")
    info(f"Target: {target}")

    auth = {}
    if user and password:
        creds = base64.b64encode(f"{user}:{password}".encode()).decode()
        auth["Authorization"] = f"Basic {creds}"
        info(f"auth: {user}:***")

    # detect Jira
    r0 = client.get(target, timeout=10)
    if not r0.ok:
        err(f"cannot reach: {r0.error}")
        return
    low = (r0.body or "").lower()
    is_jira = any(w in low for w in ("jira", "atlassian", "jira software"))
    if not is_jira:
        info("does not appear to be Jira (no atlassian markers)")
        # still check serverInfo

    divider()
    info("checking endpoints:")

    for path, desc in PATHS:
        url = target + path
        try:
            r = client.get(url, headers=auth, timeout=8)
            if not r.ok:
                continue
            if r.status == 200:
                found(f"  ACCESSIBLE: {path}  ({desc})")
                if findings:
                    findings.add_vuln({
                        "type": "jira_path_accessible",
                        "url": url,
                        "detail": f"{desc} without auth",
                    }, severity="LOW")
                if "serverInfo" in path:
                    try:
                        v = json.loads(r.body)
                        info(f"    version: {v.get('version', '?')}")
                        info(f"    build: {v.get('buildNumber', '?')}")
                    except Exception:
                        pass
                if "project" in path:
                    try:
                        data = json.loads(r.body)
                        if isinstance(data, list):
                            info(f"    {len(data)} project(s)")
                    except Exception:
                        pass
            elif r.status == 401:
                info(f"  {path}: 401 auth")
            elif r.status == 403:
                info(f"  {path}: 403")
        except Exception:
            pass

    # check for signup
    divider()
    info("checking signup...")
    r = client.get(target + "/secure/Signup!default.jspa", timeout=8)
    if r.ok and r.status == 200:
        found("SIGNUP page accessible")
        if findings:
            findings.add_vuln({
                "type": "jira_signup",
                "url": target + "/secure/Signup!default.jspa",
                "detail": "self-registration enabled",
            }, severity="MEDIUM")

    divider()
    success("Jira check complete")

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_jenkins.py — NEW FILE. Jenkins checks.
import urllib.parse
import json
import re
import base64
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_jenkins",
    "category": "web",
    "description": "Jenkins — unauth check, credentials, script console, users",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USER": "",
    "PASSWORD": "",
}
REQUIRED = ["TARGET"]

# Jenkins endpoints
PATHS = [
    ("/", "homepage"),
    ("/api/json", "API — check if accessible"),
    ("/api/json?tree=jobs[name,color]", "jobs list"),
    ("/view/all/newJob", "job creation"),
    ("/computer/", "nodes"),
    ("/manage", "management"),
    ("/script", "script console"),
    ("/scriptText", "script text endpoint"),
    ("/asynchPeople/", "users list"),
    ("/securityRealm/", "security realm"),
    ("/whoAmI/api/json", "whoami"),
    ("/jnlpJars/jenkins-cli.jar", "CLI jar"),
]


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    user = options.get("USER", "").strip()
    password = options.get("PASSWORD", "").strip()

    client = get_client(findings.workspace if findings else "default")
    module("JENKINS CHECK")
    info(f"Target: {target}")

    # auth header if given
    auth = {}
    if user and password:
        creds = base64.b64encode(f"{user}:{password}".encode()).decode()
        auth["Authorization"] = f"Basic {creds}"
        info(f"testing with credentials: {user}:***")

    # 1. check if it's Jenkins
    r0 = client.get(target, headers=auth, timeout=10)
    if not r0.ok:
        err(f"cannot reach: {r0.error}")
        return
    low = (r0.body or "").lower()
    if "jenkins" not in low and not r0.headers.get("X-Jenkins"):
        info("target doesn't appear to be Jenkins")
        if "X-Jenkins" not in r0.headers:
            info("no X-Jenkins header either — aborting")
            return

    jenkins_version = r0.headers.get("X-Jenkins", "?")
    info(f"Jenkins version: {jenkins_version}")
    if findings:
        findings.add_vuln({
            "type": "jenkins_detected",
            "url": target,
            "detail": f"version {jenkins_version}",
        }, severity="INFO")

    # 2. test endpoints
    divider()
    info("checking access to common paths:")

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
                        "type": "jenkins_path_accessible",
                        "url": url,
                        "detail": f"{desc} — status 200",
                    }, severity="MEDIUM")
                if path == "/script" or path == "/scriptText":
                    warn(f"  SCRIPT CONSOLE EXPOSED — RCE possible")
                    if findings:
                        findings.add_vuln({
                            "type": "jenkins_script_console",
                            "url": url,
                            "detail": "script console accessible — RCE",
                        }, severity="CRITICAL")
                if path == "/api/json":
                    try:
                        data = json.loads(r.body)
                        jobs = data.get("jobs", [])
                        info(f"    {len(jobs)} job(s)")
                    except Exception:
                        pass
            elif r.status == 401:
                info(f"  {path}: 401 auth required")
            elif r.status == 403:
                info(f"  {path}: 403 forbidden")
        except Exception:
            pass

    # 3. try default credentials
    divider()
    info("trying default credentials...")
    default_creds = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "jenkins"),
        ("jenkins", "jenkins"),
        ("root", "root"),
    ]
    for u, p in default_creds:
        creds = base64.b64encode(f"{u}:{p}".encode()).decode()
        r = client.get(target + "/api/json", headers={"Authorization": f"Basic {creds}"}, timeout=8)
        if r.ok and r.status == 200:
            found(f"DEFAULT CREDENTIALS WORK: {u}:{p}")
            if findings:
                findings.add_cred(u, p, target, service="jenkins")
            break

    divider()
    success("Jenkins check complete")

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_tomcat.py — NEW FILE. Tomcat/Apache specific checks.
import urllib.parse
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_tomcat",
    "category": "web",
    "description": "Apache Tomcat — manager, sample apps, CVE checks",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "CHECK_MANAGER": "yes",
    "CHECK_SAMPLES": "yes",
    "CHECK_CVES": "yes",
}
REQUIRED = ["TARGET"]

# Known Tomcat CVEs (testable via URL patterns)
CVES = [
    ("CVE-2017-12615", "PUT method write — try PUT /wanda.txt", "PUT", "/wanda.txt"),
    ("CVE-2020-1938", "AJP Ghostcat — needs AJP port 8009", "GET", "/"),
    ("CVE-2021-25329", "Session deserialization — file read", "GET", "/"),
    ("CVE-2022-22881", "JMX RMI — needs exposed port", "GET", "/"),
]

# Tomcat manager paths
MANAGER_PATHS = [
    "/manager/html",
    "/manager/text/list",
    "/manager/status/all",
    "/manager/jmxproxy/",
    "/manager/",
    "/host-manager/html",
    "/host-manager/text/list",
]

# Sample paths
SAMPLE_PATHS = [
    "/examples/",
    "/examples/servlets/servlet/SessionExample",
    "/examples/servlets/servlet/HelloWorldExample",
    "/examples/jsp/",
    "/docs/",
    "/docs/changelog.html",
    "/docs/README.txt",
]


def _check_path(client, base, path, findings, kind="manager"):
    url = base.rstrip("/") + path
    r = client.get(url, timeout=8)
    if not r.ok:
        return None
    if r.status == 200 and len(r.body) > 100:
        found(f"{kind}: {url}  ({r.status}, {len(r.body)}B)")
        if findings:
            findings.add_vuln({
                "type": f"tomcat_{kind}_exposed",
                "url": url,
                "detail": f"{r.status} response from Tomcat {kind} path",
            }, severity="MEDIUM" if kind == "manager" else "LOW")
        return (url, r)
    if r.status == 401:
        warn(f"{kind}: {url}  (auth required — basic auth)")
        if findings:
            findings.add_vuln({
                "type": f"tomcat_{kind}_exists",
                "url": url,
                "detail": f"401 on {kind} path — exists but auth required",
            }, severity="INFO")
        return (url, r)
    return None


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    check_manager = options.get("CHECK_MANAGER", "yes").lower() == "yes"
    check_samples = options.get("CHECK_SAMPLES", "yes").lower() == "yes"

    client = get_client(findings.workspace if findings else "default")
    module("TOMCAT CHECKS")
    info(f"Target: {target}")

    # baseline — see if it's actually Tomcat
    r0 = client.get(target, timeout=8)
    if not r0.ok:
        err(f"cannot reach target: {r0.error}")
        return

    server = r0.headers.get("Server", "?")
    info(f"Server header: {server}")
    is_tomcat = "tomcat" in server.lower() or "coyote" in server.lower()
    if not is_tomcat:
        info("server header not Tomcat — may still be Tomcat (config changed header)")

    divider()
    if check_manager:
        info("checking manager endpoints:")
        for path in MANAGER_PATHS:
            res = _check_path(client, target, path, findings, kind="manager")
            if res and res[1].status == 200:
                # try to detect default creds
                info(f"  {path} exposed — try cred_list...")
                # common creds (not full brute — just a few)
                for u, p in [("tomcat", "tomcat"), ("admin", "admin"),
                             ("tomcat", "s3cret"), ("admin", "s3cret"),
                             ("manager", "manager")]:
                    creds_res = client.get(res[0],
                                            headers={"Authorization":
                                                     "Basic " + __import__("base64").b64encode(f"{u}:{p}".encode()).decode()})
                    if creds_res.ok and creds_res.status == 200:
                        found(f"TOMCAT MANAGER DEFAULT CRED: {u}:{p}")
                        if findings:
                            findings.add_cred(u, p, res[0], service="tomcat_manager")
                        break

    divider()
    if check_samples:
        info("checking sample apps:")
        for path in SAMPLE_PATHS:
            _check_path(client, target, path, findings, kind="samples")

    divider()
    success("Tomcat check complete")

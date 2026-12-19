# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_hostheader.py — REPLACE. Cache poisoning check, reset-poisoning, host bypass.
import urllib.parse
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_hostheader",
    "category": "web",
    "description": "Host header injection — reflection, cache poisoning, reset poisoning",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "FAKE_HOST": "evil.example",
}
REQUIRED = ["TARGET"]


def _host_of(target):
    parsed = urllib.parse.urlparse(target if "://" in target else "http://" + target)
    return parsed.hostname or target


def run(options, findings=None):
    target = options["TARGET"].strip()
    fake = options["FAKE_HOST"].strip()
    client = get_client(findings.workspace if findings else "default")
    module("HOST HEADER INJECTION")
    info(f"Target: {target}")
    info(f"Fake Host: {fake}")

    hits = 0

    # 1. basic reflection
    r = client.get(target, headers={"Host": fake})
    if r.ok:
        reflected = fake in (r.body or "")
        header_reflected = any(fake in str(v) for v in r.headers.values())
        if reflected or header_reflected:
            found(f"Host header reflected in response")
            warn(f"  reflected in: {'body' if reflected else ''} {'header' if header_reflected else ''}")
            hits += 1
            if findings:
                findings.add_vuln({
                    "type": "host_header_reflection",
                    "url": target,
                    "detail": f"fake host '{fake}' reflected",
                }, severity="MEDIUM")

    # 2. password reset poisoning — check if reset flow reflects host
    # try /forgot, /password/reset etc
    reset_endpoints = ["/forgot", "/forgot-password", "/password/reset",
                        "/account/forgot", "/users/password/new"]
    for ep in reset_endpoints:
        url = urllib.parse.urljoin(target, ep)
        r2 = client.get(url, headers={"Host": fake})
        if r2.ok and r2.status == 200:
            if "email" in (r2.body or "").lower() and fake in (r2.body or ""):
                found(f"Host reflected on reset form {ep}")
                hits += 1
                if findings:
                    findings.add_vuln({
                        "type": "host_header_reflection",
                        "url": url,
                        "detail": "host header reflected on password reset page",
                    }, severity="MEDIUM")

    # 3. cache poisoning — send twice, check if response stays poisoned
    r_a = client.get(target, headers={
        "Host": fake,
        "X-Forwarded-Host": fake,
        "X-Forwarded-For": "127.0.0.1",
    })
    if r_a.ok:
        if fake in (r_a.body or ""):
            # verify with a normal request
            r_b = client.get(target)
            if r_b.ok and fake in (r_b.body or ""):
                found("Cache poisoning candidate — poisoned response persisted")
                hits += 1
                if findings:
                    findings.add_vuln({
                        "type": "host_header_cache_poisoning",
                        "url": target,
                        "detail": "X-Forwarded-Host reflected and cached",
                    }, severity="HIGH")
            else:
                info("  response has fake host but not cached")

    # 4. X-Forwarded-Host variants
    xfh_headers = [
        ("X-Forwarded-Host", fake),
        ("X-Host", fake),
        ("X-Forwarded-Server", fake),
        ("Forwarded", f"host={fake}"),
        ("X-Original-URL", f"http://{fake}/"),
    ]
    for hname, hval in xfh_headers:
        r3 = client.get(target, headers={hname: hval})
        if r3.ok and fake in (r3.body or ""):
            found(f"{hname} reflected in body")
            hits += 1
            if findings:
                findings.add_vuln({
                    "type": "host_header_reflection",
                    "url": target,
                    "detail": f"{hname}: {hval} reflected",
                }, severity="MEDIUM")

    divider()
    if hits:
        success(f"host header check complete — {hits} finding(s)")
    else:
        info("host header check complete — no reflection detected")
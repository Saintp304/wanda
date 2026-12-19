# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_oauth.py — NEW FILE. OAuth misconfig tests.
import urllib.parse
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_oauth",
    "category": "web",
    "description": "OAuth misconfig — redirect_uri, state, scope, CSRF",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,        # OAuth authorize URL
    "CLIENT_ID": "",
    "REDIRECT_URI": "",
    "EVIL_REDIRECT": "https://evil.example/",
}
REQUIRED = ["TARGET"]


def _parse_url(url):
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    return p, qs


def _test_redirect(client, url, evil, findings):
    """Test open redirect via redirect_uri."""
    p, qs = _parse_url(url)
    orig_redirect = qs.get("redirect_uri", [""])[0]
    if not orig_redirect:
        return False

    # test 1 — evil redirect
    qs_new = dict(qs)
    qs_new["redirect_uri"] = [evil]
    test_url = urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(qs_new, doseq=True)))
    r = client.get(test_url, follow_redirects=False)
    if not r.ok:
        return False
    loc = ""
    for k, v in r.headers.items():
        if k.lower() == "location":
            loc = v
            break
    if evil in loc:
        return True
    # check 3xx status
    if r.status in (301, 302, 303, 307, 308) and "evil.example" in loc:
        return True
    return False


def _test_state_csrf(client, url, findings):
    """Check if state parameter is present and validated."""
    p, qs = _parse_url(url)
    state = qs.get("state", [""])[0]
    if not state:
        return "missing"
    # try tampering — replace state with random
    qs_new = dict(qs)
    qs_new["state"] = ["wanda_tampered_state_" + str(int(time.time()))]
    test_url = urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(qs_new, doseq=True)))
    r = client.get(test_url, follow_redirects=False)
    if r.ok and r.status in (301, 302, 303, 307, 308):
        # check if server redirected to valid or error
        loc = ""
        for k, v in r.headers.items():
            if k.lower() == "location":
                loc = v
                break
        if "error" in loc.lower() or "invalid" in loc.lower():
            return "validated"  # good
    if r.ok and r.status in (400, 401, 403):
        return "validated"
    return "not_validated"


def run(options, findings=None):
    target = options["TARGET"].strip()
    client_id = options.get("CLIENT_ID", "").strip()
    redirect_uri = options.get("REDIRECT_URI", "").strip()
    evil = options.get("EVIL_REDIRECT", "https://evil.example/").strip()

    client = get_client(findings.workspace if findings else "default")
    module("OAUTH MISCONFIG CHECK")
    info(f"Target: {target}")

    # Check if URL has oauth params
    parsed, qs = _parse_url(target)
    info(f"query params: {', '.join(qs.keys()) if qs else '(none)'}")

    # 1. Check redirect_uri validation
    if "redirect_uri" in qs:
        info(f"current redirect_uri: {qs['redirect_uri'][0]}")
        if _test_redirect(client, target, evil, findings):
            found(f"OPEN REDIRECT in OAuth: redirect_uri accepts {evil}")
            if findings:
                findings.add_vuln({
                    "type": "oauth_redirect_uri",
                    "url": target,
                    "detail": f"redirect_uri accepts any value: {evil}",
                }, severity="HIGH")
        else:
            info("redirect_uri rejects evil.example (good)")

        # test with attacker subdomain suffix
        evil_suffix = qs["redirect_uri"][0] + ".evil.example"
        if _test_redirect(client, target, evil_suffix, findings):
            found(f"Open redirect via suffix: {evil_suffix}")
            if findings:
                findings.add_vuln({
                    "type": "oauth_redirect_suffix",
                    "url": target,
                    "detail": f"redirect_uri suffix accepted: {evil_suffix}",
                }, severity="HIGH")
    else:
        info("no redirect_uri in URL — manual review needed")

    # 2. Check state parameter
    divider()
    info("checking state parameter for CSRF...")
    state_test = _test_state_csrf(client, target, findings)
    if state_test == "missing":
        warn("STATE parameter MISSING — OAuth CSRF possible")
        if findings:
            findings.add_vuln({
                "type": "oauth_missing_state",
                "url": target,
                "detail": "no state param — OAuth CSRF",
            }, severity="MEDIUM")
    elif state_test == "not_validated":
        warn("STATE parameter not validated — OAuth CSRF possible")
        if findings:
            findings.add_vuln({
                "type": "oauth_state_csrf",
                "url": target,
                "detail": "state tampered accepted",
            }, severity="MEDIUM")
    elif state_test == "validated":
        info("state is validated (good)")
    else:
        info("state test inconclusive")

    # 3. Check scope confusion (if scope present)
    if "scope" in qs:
        info(f"scope: {qs['scope'][0]}")
        # check for admin scopes
        if "admin" in qs.get("scope", [""])[0].lower():
            info("admin scope in URL — check if enforced")

    divider()
    success("OAuth check complete")
    info("note: OAuth has many flows — manual testing for auth-code, PKCE, token grants needed")

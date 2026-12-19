# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_oauth_flow.py — NEW FILE. Full OAuth flow testing (auth-code, PKCE, redirect).
import urllib.request
import urllib.error
import urllib.parse
import json
import re
import base64
import hashlib
import secrets
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_oauth_flow",
    "category": "web",
    "description": "Full OAuth flow testing — PKCE bypass, redirect abuse, token reuse",
    "short_desc": "OAuth flow + PKCE",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "AUTH_URL": "",        # https://provider.com/oauth/authorize
    "TOKEN_URL": "",       # https://provider.com/oauth/token
    "CLIENT_ID": "",
    "REDIRECT_URI": "",
    "SCOPE": "openid",
    "RESPONSE_TYPE": "code",
    "REDIRECT_ATTACK": "https://evil.example/",
    "TIMEOUT": "15",
}
REQUIRED = ["AUTH_URL", "CLIENT_ID", "REDIRECT_URI"]

# OAuth flow probes
REDIRECT_TESTS = [
    "https://evil.example/",
    "https://evil.example{redirect_path}",
    "https://evil.example?{redirect_query}",
    "{redirect_uri}.evil.example",
    "https://evil.example/.{redirect_uri}",
    "//evil.example{redirect_path}",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
]


def _build_auth_url(base_url, params):
    parsed = urllib.parse.urlparse(base_url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    for k, v in params.items():
        qs[k] = [v] if isinstance(v, str) else [v]
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(qs, doseq=True)))


def _submit(client, url, method="GET", data=None, follow=False):
    try:
        if method == "POST":
            r = client.post(url, data=urllib.parse.urlencode(data).encode() if data else None,
                            follow_redirects=follow)
        else:
            r = client.get(url, follow_redirects=follow)
        return r
    except Exception:
        return None


def _test_redirect_variants(client, auth_url, client_id, redirect_uri, scope, response_type, attack):
    """Test various redirect_uri bypasses."""
    hits = 0
    parsed = urllib.parse.urlparse(redirect_uri)
    path = parsed.path or ""
    q = parsed.query or ""

    variants = [
        ("baseline", redirect_uri),
        ("open redirect", attack),
        ("path suffix", f"{redirect_uri}{attack.replace('https://','')}"),
        ("evil subdomain", f"https://evil.{parsed.netloc}"),
        ("suffix attack", f"{redirect_uri}.evil.example"),
        ("path confusion", f"{redirect_uri}/../{attack.split('//')[1]}"),
        ("null char", f"{redirect_uri}%00{attack}"),
        ("double encoded", urllib.parse.quote(redirect_uri, safe="") + "%2f..%2f"),
        ("javascript scheme", "javascript:alert(1)"),
        ("data scheme", "data:text/html,<script>alert(1)</script>"),
    ]

    for name, variant in variants:
        params = {
            "client_id": client_id,
            "redirect_uri": variant,
            "response_type": response_type,
            "scope": scope,
        }
        url = _build_auth_url(auth_url, params)
        r = client.get(url, follow_redirects=False)
        if not r.ok:
            continue

        loc = ""
        for k, v in r.headers.items():
            if k.lower() == "location":
                loc = v
                break

        if r.status in (301, 302, 303, 307, 308):
            if "evil.example" in loc:
                found(f"redirect_uri BYPASS ({name}): {variant!r} → {loc[:100]}")
                hits += 1
                if findings:
                    findings.add_vuln({
                        "type": "oauth_redirect_bypass",
                        "url": url,
                        "detail": f"{name}: redirect to evil.example",
                    }, severity="CRITICAL")
            elif r.status == 200 and "error" in (r.body or "").lower():
                info(f"  {name}: rejected ({r.status})")

        time.sleep(0.2)
    return hits


def _test_pkce(client, auth_url, client_id, redirect_uri, scope, response_type):
    """Test PKCE — does the server accept a downgrade or missing code_challenge?"""
    hits = 0

    # 1. request without PKCE
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": response_type,
        "scope": scope,
    }
    url = _build_auth_url(auth_url, params)
    r = client.get(url, follow_redirects=False)
    if r.ok and r.status in (301, 302):
        loc = ""
        for k, v in r.headers.items():
            if k.lower() == "location":
                loc = v
                break
        if "code=" in loc:
            info(f"  PKCE downgrade: flow returned authorization code without PKCE")
            hits += 1
            if findings:
                findings.add_vuln({
                    "type": "oauth_pkce_downgrade",
                    "url": url,
                    "detail": "server accepts flow without PKCE",
                }, severity="MEDIUM")
    return hits


def run(options, findings=None):
    auth_url = options["AUTH_URL"].strip()
    token_url = options.get("TOKEN_URL", "").strip()
    client_id = options["CLIENT_ID"].strip()
    redirect_uri = options["REDIRECT_URI"].strip()
    scope = options.get("SCOPE", "openid").strip()
    response_type = options.get("RESPONSE_TYPE", "code").strip()
    attack = options.get("REDIRECT_ATTACK", "https://evil.example/").strip()
    timeout = int(options.get("TIMEOUT", "15"))

    client = get_client(findings.workspace if findings else "default")
    module("OAUTH FLOW TEST")
    info(f"Auth URL: {auth_url}")
    info(f"Client ID: {client_id}")
    info(f"Redirect URI: {redirect_uri}")
    info(f"Scope: {scope}")
    info(f"Response type: {response_type}")

    hits = 0

    # 1. Redirect bypass tests
    divider()
    info("redirect_uri bypass variants:")
    hits += _test_redirect_variants(client, auth_url, client_id, redirect_uri,
                                     scope, response_type, attack)

    # 2. PKCE downgrade
    divider()
    info("PKCE downgrade test:")
    hits += _test_pkce(client, auth_url, client_id, redirect_uri, scope, response_type)

    # 3. state parameter check
    divider()
    info("state parameter check:")
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": response_type,
        "scope": scope,
    }
    url = _build_auth_url(auth_url, params)
    r = client.get(url, follow_redirects=False)
    if r.ok and r.status in (301, 302):
        # no state check
        info("response redirects without state parameter — CSRF likely")
        hits += 1
        if findings:
            findings.add_vuln({
                "type": "oauth_state_csrf",
                "url": url,
                "detail": "no state in auth URL redirect",
            }, severity="MEDIUM")
    else:
        info(f"  server response without state: {r.status if r.ok else 'error'}")

    # 4. If code received — try to reuse it
    if token_url and r.ok and "code=" in (r.headers.get("Location", "")):
        divider()
        info("attempting to exchange code at token_url...")
        code = urllib.parse.parse_qs(urllib.parse.urlparse(
            r.headers.get("Location", "")).query).get("code", [""])[0]
        if code:
            token_data = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
            }
            r2 = client.post(token_url, data=urllib.parse.urlencode(token_data).encode())
            if r2.ok and r2.status == 200:
                info(f"  token endpoint returned {len(r2.body)} bytes")
                if "access_token" in (r2.body or "").lower():
                    found("received access_token — token reuse possible")
                    hits += 1

    divider()
    if hits:
        success(f"OAuth flow — {hits} issue(s) found")
    else:
        info("OAuth flow — no issues detected")
        info("note: this tests the auth endpoint. For full flow testing:")
        info("  1. Follow redirect manually")
        info("  2. Try code reuse")
        info("  3. Check token scope in jwt.io")

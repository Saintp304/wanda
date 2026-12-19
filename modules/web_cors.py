# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_cors.py — REPLACE. Auto-expands from findings.
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_cors",
    "category": "web",
    "description": "CORS misconfig — auto-expands from findings",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None, "ATTACK_ORIGIN": "https://evil.example", "EXPAND": "yes"}
REQUIRED = ["TARGET"]

TEST_ORIGINS = [
    "https://evil.example", "https://attacker.com", "null",
    "https://target.com.evil.example", "https://eviltarget.com",
    "http://localhost", "http://127.0.0.1",
]


def _test(client, url, origin):
    r = client.get(url, headers={"Origin": origin})
    if not r.ok:
        return None
    hlow = {k.lower(): v for k, v in r.headers.items()}
    return {
        "origin": origin,
        "acao": hlow.get("access-control-allow-origin", ""),
        "acac": hlow.get("access-control-allow-credentials", "").lower(),
    }


def _analyze(client, url, custom, findings):
    hits = 0
    origins = [custom] + TEST_ORIGINS
    seen = set()
    origins = [o for o in origins if not (o in seen or seen.add(o))]
    for origin in origins:
        res = _test(client, url, origin)
        if not res or not res["acao"]:
            continue
        if res["acao"] == origin and res["acac"] == "true":
            found(f"CORS CRITICAL: {url} reflects {origin!r} + creds")
            if findings:
                findings.add_vuln({
                    "type": "cors_reflected_with_creds",
                    "url": url,
                    "detail": f"origin {origin} + credentials=true",
                }, severity="CRITICAL")
            return 1
        if res["acao"] == origin:
            found(f"CORS reflects {origin!r} @ {url}")
            if findings:
                findings.add_vuln({"type": "cors_reflected", "url": url,
                                   "detail": f"origin {origin}"}, severity="MEDIUM")
            return 1
        if res["acao"] == "*":
            found(f"CORS wildcard @ {url}")
            if findings:
                findings.add_vuln({"type": "cors_wildcard", "url": url,
                                   "detail": "ACAO=*"}, severity="MEDIUM")
            return 1
    return hits


def run(options, findings=None):
    given = options["TARGET"].strip()
    custom = options.get("ATTACK_ORIGIN", "https://evil.example").strip()
    expand = options.get("EXPAND", "yes").lower() == "yes"
    client = get_client(findings.workspace if findings else "default")
    module("CORS MISCONFIG CHECK")
    info(f"Input: {given}")

    if expand and findings:
        targets = findings.expand_targets(given, mode="urls")[:20]
        info(f"findings expansion: {len(targets)} URL(s)")
    else:
        targets = [given]

    divider()
    total = 0
    for i, url in enumerate(targets, 1):
        info(f"[{i}/{len(targets)}] {url}")
        try:
            total += _analyze(client, url, custom, findings)
        except Exception as e:
            warn(f"  error: {e}")

    divider()
    if total:
        success(f"CORS check — {total} finding(s)")
    else:
        info("CORS check — no misconfig")
# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_openredirect.py — REPLACE. Auto-expands from findings.
import urllib.parse
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_openredirect",
    "category": "web",
    "description": "Open redirect — auto-expands from findings",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None, "EXPAND": "yes"}
REQUIRED = ["TARGET"]

REDIR_PARAMS = ["url", "next", "redirect", "return", "continue", "dest",
                "target", "goto", "forward", "callback", "redirect_to"]
PROBES = ["https://example.org/mx", "//example.org/mx", "//google.com/mx"]


def _test(client, url, findings):
    r = client.get(url, follow_redirects=False)
    if not r.ok:
        return 0
    loc = ""
    for k, v in r.headers.items():
        if k.lower() == "location":
            loc = v
            break
    if not loc:
        return 0
    if any(host in loc for host in ("example.org", "google.com")):
        found(f"open redirect: {url} → {loc}")
        if findings:
            findings.add_vuln({
                "type": "open_redirect",
                "url": url,
                "detail": f"Location: {loc}",
            }, severity="MEDIUM")
        return 1
    return 0


def run(options, findings=None):
    given = options["TARGET"].strip()
    expand = options.get("EXPAND", "yes").lower() == "yes"
    client = get_client(findings.workspace if findings else "default")
    module("OPEN REDIRECT PROBE")
    info(f"Input: {given}")

    if expand and findings:
        targets = [u for u in findings.expand_targets(given, mode="urls") if "?" in u]
        if not targets:
            targets = [given]
        info(f"findings expansion: {len(targets)} URL(s)")
    else:
        targets = [given]

    divider()
    total = 0
    for url in targets[:30]:
        parsed = urllib.parse.urlparse(url)
        params = list(urllib.parse.parse_qs(parsed.query).keys()) or REDIR_PARAMS[:8]
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for p in params:
            for probe in PROBES:
                q = dict(urllib.parse.parse_qs(parsed.query, keep_blank_values=True))
                q = {k: (v[0] if v else "") for k, v in q.items()}
                q[p] = probe
                test_url = base + "?" + urllib.parse.urlencode(q)
                total += _test(client, test_url, findings)

    divider()
    if total:
        success(f"open redirect probe — {total} finding(s)")
    else:
        info("open redirect probe — none")
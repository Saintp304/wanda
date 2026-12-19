# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_ratelimit.py — REPLACE. Adaptive, detects rate limit headers.
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_ratelimit",
    "category": "web",
    "description": "Rate-limit detection — status codes, Retry-After, X-RateLimit-*",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None, "COUNT": "30", "DELAY": "0.2"}
REQUIRED = ["TARGET"]

RATELIMIT_HEADERS = (
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
    "retry-after", "x-rate-limit-limit", "x-rate-limit-remaining",
)


def run(options, findings=None):
    target = options["TARGET"].strip()
    count = int(options.get("COUNT", "30"))
    delay = float(options.get("DELAY", "0.2"))

    client = get_client(findings.workspace if findings else "default")
    module("RATE LIMIT DETECTION")
    info(f"Target: {target}")
    info(f"Sending {count} requests, {delay}s apart")

    statuses = []
    blocked_at = None
    limit_headers = {}

    for i in range(count):
        r = client.get(target)
        if not r.ok:
            info(f"req {i + 1}: no response")
            continue
        statuses.append(r.status)
        # check for rate limit headers
        for k, v in r.headers.items():
            if k.lower() in RATELIMIT_HEADERS:
                limit_headers[k.lower()] = v
        if r.status in (429, 503, 403):
            warn(f"rate limit hit at request {i + 1} — HTTP {r.status}")
            blocked_at = i + 1
            break
        time.sleep(delay)

    divider()
    ok = sum(1 for s in statuses if s == 200)

    if limit_headers:
        divider()
        info("Rate-limit headers observed:")
        for k, v in limit_headers.items():
            info(f"  {k}: {v}")

    if blocked_at:
        success(f"rate limit active — blocked at request {blocked_at}")
        if findings:
            findings.add_vuln({
                "type": "rate_limit_present",
                "url": target,
                "detail": f"blocked at req {blocked_at} (HTTP {statuses[-1]})",
            }, severity="INFO")
    else:
        if ok >= count * 0.9:
            found(f"no rate limit — {ok}/{count} succeeded")
            if findings:
                findings.add_vuln({
                    "type": "no_rate_limit",
                    "url": target,
                    "detail": f"{ok}/{count} succeeded — no blocking",
                }, severity="MEDIUM")
        else:
            info(f"partial responses — {ok}/{count} ok, no clear rate limit")

    divider()
    success("rate-limit check complete")
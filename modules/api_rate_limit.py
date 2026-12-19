# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_rate_limit.py — NEW FILE. API rate limit testing.
import urllib.parse
import time
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_rate_limit",
    "category": "web",
    "description": "API rate limit testing — burst requests, check headers",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "METHOD": "GET",
    "COUNT": "100",
    "THREADS": "10",
    "BODY": "",
}
REQUIRED = ["TARGET"]

RATE_HEADERS = (
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "ratelimit-limit", "ratelimit-remaining", "retry-after",
    "x-rate-limit-limit", "x-rate-limit-remaining",
)


def _send(client, url, method, body):
    try:
        if method == "POST":
            return client.post(url, json_body={"fuzz": "wanda"})
        return client.get(url, timeout=10)
    except Exception:
        return None


def run(options, findings=None):
    target = options["TARGET"].strip()
    method = options.get("METHOD", "GET").upper()
    count = int(options.get("COUNT", "100"))
    threads = min(50, int(options.get("THREADS", "10")))

    client = get_client(findings.workspace if findings else "default")
    module("API RATE LIMIT TEST")
    info(f"Target: {target}")
    info(f"Method: {method}  |  {count} requests  |  {threads} threads")

    statuses = []
    headers_seen = {}
    blocked_at = None
    import threading as _th
    lock = _th.Lock()

    def _worker(i):
        r = _send(client, target, method, "")
        if not r or not r.ok:
            return
        with lock:
            statuses.append(r.status)
            if r.status in (429, 503) and blocked_at is None:
                blocked_at = i
            for k, v in r.headers.items():
                if k.lower() in RATE_HEADERS:
                    headers_seen[k.lower()] = v

    divider()
    info(f"sending {count} requests...")
    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(_worker, range(count)))

    divider()
    ok_count = sum(1 for s in statuses if s == 200)
    blocked = sum(1 for s in statuses if s == 429)
    info(f"responses: 200={ok_count}  429={blocked}  total={len(statuses)}")

    if headers_seen:
        info("rate limit headers:")
        for k, v in headers_seen.items():
            print(f"  {C.CYAN}{k}{C.RESET}: {v}")

    if blocked > 0:
        found(f"RATE LIMIT ACTIVE — {blocked} 429 responses")
        if findings:
            findings.add_vuln({
                "type": "api_rate_limit_present",
                "url": target,
                "detail": f"{blocked}/{count} blocked with 429",
            }, severity="INFO")
    elif ok_count >= count * 0.9:
        found(f"NO RATE LIMIT — {ok_count}/{count} succeeded")
        if findings:
            findings.add_vuln({
                "type": "api_no_rate_limit",
                "url": target,
                "detail": f"{ok_count}/{count} succeeded with no blocking",
            }, severity="MEDIUM")

    divider()
    success("rate limit test complete")

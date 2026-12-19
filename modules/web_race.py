# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_race.py — NEW FILE. Race condition detection.
import urllib.parse
import threading
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_race",
    "category": "web",
    "description": "Race condition — parallel requests same endpoint, check response diff",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "COUNT": "10",
    "THREADS": "10",
    "METHOD": "POST",
    "BODY": "",
    "CTYPE": "application/json",
    "DELAY": "0",
}
REQUIRED = ["TARGET"]

_lock = threading.Lock()
_responses = []


def _send(client, url, method, body, ctype):
    try:
        if method == "POST":
            if "json" in ctype.lower() or body.startswith("{"):
                r = client.post(url, json_body={"race": str(time.time())})
            else:
                r = client.post(url, data=body.encode(), ctype=ctype)
        else:
            r = client.get(url)
        return {
            "status": r.status if r.ok else None,
            "body": r.body[:200] if r.ok else "",
            "error": r.error,
        }
    except Exception as e:
        return {"status": None, "body": "", "error": str(e)}


def run(options, findings=None):
    target = options["TARGET"].strip()
    count = int(options.get("COUNT", "10"))
    threads = int(options.get("THREADS", "10"))
    method = options.get("METHOD", "POST").upper()
    body = options.get("BODY", "")
    ctype = options.get("CTYPE", "application/json")

    client = get_client(findings.workspace if findings else "default")
    module("RACE CONDITION")
    info(f"Target: {target}")
    info(f"Method: {method}  |  {count} requests  |  {threads} threads")

    # baseline single request
    r0 = client.get(target) if method == "GET" else client.post(target, json_body={"race": "baseline"})
    if not r0.ok:
        err(f"cannot reach: {r0.error}")
        return
    base_status = r0.status
    base_body = r0.body
    info(f"baseline: status={base_status} size={len(base_body)}")

    divider()
    info("launching concurrent requests...")

    _responses.clear()

    def _worker():
        with _lock:
            _responses.append(_send(client, target, method, body, ctype))

    workers = []
    start = time.time()
    for _ in range(threads):
        t = threading.Thread(target=_worker)
        t.start()
        workers.append(t)
    for t in workers:
        t.join()
    elapsed = time.time() - start

    # analyze
    statuses = [r["status"] for r in _responses if r["status"]]
    unique_statuses = set(statuses)
    body_lens = [len(r["body"]) for r in _responses]

    info(f"completed in {elapsed:.2f}s — {len(statuses)} responses")
    info(f"statuses: {dict((s, statuses.count(s)) for s in unique_statuses)}")
    info(f"body sizes: min={min(body_lens) if body_lens else 0} max={max(body_lens) if body_lens else 0}")

    divider()
    # check for race signal:
    # 1. more than one response status → server behavior changed mid-flight
    # 2. body sizes differ → response content varied
    race_signal = False
    if len(unique_statuses) > 1:
        race_signal = True
        found(f"RACE SIGNAL: multiple response statuses: {unique_statuses}")
    if body_lens and (max(body_lens) - min(body_lens)) > 50:
        race_signal = True
        found(f"RACE SIGNAL: response sizes differ by {max(body_lens) - min(body_lens)} bytes")

    if race_signal:
        if findings:
            findings.add_vuln({
                "type": "race_condition",
                "url": target,
                "detail": f"{count} requests — status diversity {unique_statuses}, body diff {max(body_lens) - min(body_lens)}B",
            }, severity="MEDIUM")
        success("Race condition signal detected — verify manually")
    else:
        info("No race signal — responses were consistent")
        info("note: race detection is noisy — try increasing COUNT and lowering DELAY")

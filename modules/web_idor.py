# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_idor.py — NEW FILE. IDOR (Insecure Direct Object Reference).
import urllib.parse
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_idor",
    "category": "web",
    "description": "IDOR — enumerate numeric ID params, detect unauthorized access",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "PARAM": "",
    "RANGE_START": "1",
    "RANGE_END": "20",
    "DELAY": "0.2",
    "SIMILAR_SIZE": "0.7",   # if response size > 70% of baseline, possible valid
}
REQUIRED = ["TARGET"]


def _test_id(client, url, param, value, findings, base_url, base_size, base_body, base_status):
    parsed = urllib.parse.urlparse(url)
    qs = {k: (v[0] if v else "") for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    qs[param] = str(value)
    test_url = base_url + "?" + urllib.parse.urlencode(qs)
    r = client.get(test_url, timeout=10)
    if not r.ok:
        return False
    size = len(r.body or "")
    if r.status != base_status:
        if 200 <= r.status < 300:
            return True  # different status but successful — interesting
        return False
    if size > base_size * 0.7 and size < base_size * 3:
        return True  # similar size range — same resource type
    return False


def run(options, findings=None):
    given = options["TARGET"].strip()
    param_opt = options.get("PARAM", "").strip()
    range_start = int(options.get("RANGE_START", "1"))
    range_end = int(options.get("RANGE_END", "20"))
    delay = float(options.get("DELAY", "0.2"))

    client = get_client(findings.workspace if findings else "default")
    module("IDOR DETECTION")
    info(f"Target: {given}")

    parsed = urllib.parse.urlparse(given)
    params = [param_opt] if param_opt else list(urllib.parse.parse_qs(parsed.query).keys())
    if not params:
        info("no query params — set PARAM=id")
        return

    # find the param that looks like an ID
    param = None
    for p in params:
        low = p.lower()
        if any(w in low for w in ("id", "uid", "user", "account", "profile", "doc", "file", "order", "item")):
            param = p
            break
    if not param and params:
        param = params[0]
    info(f"Param: {param}")

    # baseline response
    base_url = urllib.parse.urlunparse(parsed._replace(query=""))
    r0 = client.get(given, timeout=10)
    if not r0.ok:
        err(f"cannot reach: {r0.error}")
        return
    base_size = len(r0.body or "")
    base_status = r0.status
    base_body = r0.body
    info(f"baseline: status={base_status} size={base_size}")

    divider()
    info(f"enumerating IDs {range_start}–{range_end}")
    hits = 0
    for value in range(range_start, range_end + 1):
        try:
            if _test_id(client, given, param, value, findings, base_url, base_size, base_body, base_status):
                # check if it returns actual data (not "not found")
                parsed2 = urllib.parse.urlparse(given)
                qs = {k: (v[0] if v else "") for k, v in urllib.parse.parse_qs(parsed2.query, keep_blank_values=True).items()}
                qs[param] = str(value)
                test_url = base_url + "?" + urllib.parse.urlencode(qs)
                r = client.get(test_url, timeout=10)
                if r.ok and r.status == 200:
                    low = (r.body or "").lower()
                    if any(w in low for w in ("not found", "does not exist", "404", "error")):
                        info(f"  ID={value} → 200 but 'not found' text")
                        continue
                    found(f"ID={value} → 200 ({len(r.body)} bytes) — different content")
                    hits += 1
                    if findings:
                        findings.add_vuln({
                            "type": "idor",
                            "url": test_url,
                            "param": param,
                            "detail": f"ID {value} returned {r.status} — {len(r.body)}B",
                        }, severity="HIGH")
                    if hits >= 5:
                        info("stopping at 5 hits")
                        break
        except Exception:
            continue
        time.sleep(delay)

    divider()
    if hits:
        success(f"IDOR — {hits} accessible ID(s) found")
    else:
        info("IDOR — no unauthorized access detected")
        info("note: manual verification required — response content matters")

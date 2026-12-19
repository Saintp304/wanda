# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_cmd_inj.py — NEW FILE. Command injection detection.
import urllib.parse
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_cmd_inj",
    "category": "web",
    "description": "Command injection — time-based + output-based, multi-context",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "PARAM": "",
    "DELAY": "0.3",
    "TIME_DELAY": "3",
    "MODE": "all",     # all | time | output
    "EXPAND": "yes",
}
REQUIRED = ["TARGET"]

# Output-based payloads — the command echoes a specific marker
OUTPUT_PAYLOADS = [
    ("; echo WANDA_MARKER", "WANDA_MARKER"),
    ("| echo WANDA_MARKER", "WANDA_MARKER"),
    ("&& echo WANDA_MARKER", "WANDA_MARKER"),
    ("`echo WANDA_MARKER`", "WANDA_MARKER"),
    ("$(echo WANDA_MARKER)", "WANDA_MARKER"),
    ("; echo WANDA_MARKER; #", "WANDA_MARKER"),
    ("| echo WANDA_MARKER |", "WANDA_MARKER"),
]

# Time-based payloads
TIME_PAYLOADS = [
    ("; sleep {T}", "sleep"),
    ("| sleep {T}", "sleep"),
    ("&& sleep {T}", "sleep"),
    ("$(sleep {T})", "sleep"),
    ("`sleep {T}`", "sleep"),
    ("; ping -c {T} 127.0.0.1", "ping"),
]


def _test_url(client, url, param, payload, findings, mode, time_delay):
    parsed = urllib.parse.urlparse(url)
    qs = {k: (v[0] if v else "") for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    if param and param not in qs:
        qs[param] = payload
        test_url = url + ("&" if "?" in url else "?") + urllib.parse.urlencode(qs)
    else:
        base_url = urllib.parse.urlunparse(parsed._replace(query=""))
        qs[param] = payload
        test_url = base_url + "?" + urllib.parse.urlencode(qs)

    if mode in ("all", "time"):
        # baseline timing
        r0 = client.get(test_url.replace(urllib.parse.quote(payload, safe=""), "test"))
        baseline_time = r0.elapsed if r0.ok else 0
        for tpl, tt in TIME_PAYLOADS:
            tp = tpl.replace("{T}", str(time_delay))
            actual_payload = tp
            actual_url = test_url.replace(urllib.parse.quote(payload, safe=""), urllib.parse.quote(actual_payload, safe=""))
            if not r0.ok:
                continue
            r = client.get(actual_url, timeout=time_delay + 5)
            if not r.ok:
                continue
            if r.elapsed - baseline_time >= time_delay * 0.7:
                found(f"TIME-BASED CMD INJ: {param} = {tp!r}")
                info(f"  delay {r.elapsed - baseline_time:.1f}s vs baseline {baseline_time:.1f}s")
                if findings:
                    findings.add_vuln({
                        "type": "command_injection_time",
                        "url": test_url,
                        "param": param,
                        "detail": f"time payload {tp!r} caused delay {r.elapsed:.1f}s",
                    }, severity="HIGH")
                return 1

    if mode in ("all", "output"):
        for tpl, marker in OUTPUT_PAYLOADS:
            actual_payload = tpl
            actual_url = test_url.replace(urllib.parse.quote(payload, safe=""), urllib.parse.quote(actual_payload, safe=""))
            try:
                r = client.get(actual_url, timeout=10)
                if r.ok and marker in (r.body or ""):
                    found(f"OUTPUT-BASED CMD INJ: {param} = {tpl!r}")
                    info(f"  marker '{marker}' found in response")
                    if findings:
                        findings.add_vuln({
                            "type": "command_injection_output",
                            "url": actual_url,
                            "param": param,
                            "detail": f"payload {tpl!r} — output echoed {marker}",
                        }, severity="HIGH")
                    return 1
            except Exception:
                pass

    return 0


def run(options, findings=None):
    given = options["TARGET"].strip()
    param_opt = options.get("PARAM", "").strip()
    mode = options.get("MODE", "all").lower()
    time_delay = int(options.get("TIME_DELAY", "3"))
    expand = options.get("EXPAND", "yes").lower() == "yes"

    client = get_client(findings.workspace if findings else "default")
    module("COMMAND INJECTION")
    info(f"Target: {given}")

    if expand and findings:
        targets = [u for u in findings.expand_targets(given, mode="urls") if "?" in u]
        if not targets:
            targets = [given]
        info(f"expanded to {len(targets)} param-bearing URL(s)")
    else:
        targets = [given]

    parsed = urllib.parse.urlparse(targets[0])
    params = [param_opt] if param_opt else list(urllib.parse.parse_qs(parsed.query).keys())
    if not params:
        params = ["cmd", "exec", "command", "exec", "execute", "run", "ping", "host", "ip", "address", "url", "file", "path"]
        info(f"no params — trying common: {', '.join(params[:8])}")

    divider()
    info(f"mode: {mode}  |  {len(params)} param(s)  |  {len(targets)} URL(s)")

    total = 0
    for target in targets[:10]:
        for param in params:
            res = _test_url(client, target, param, "test", findings, mode, time_delay)
            total += res
            if res:
                break

    divider()
    if total:
        success(f"Command injection — {total} finding(s)")
    else:
        info("Command injection — no detection")
        info("tip: time-based is more reliable on slow targets, output-based is more direct")

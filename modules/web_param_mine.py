# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_param_mine.py — NEW FILE. Creates modules/web_param_mine.py
# Mines parameters from a page + its JS, dedupes, can feed other modules.
import urllib.parse
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_param_mine",
    "category": "web",
    "description": "Parameter miner — extracts params from URL, forms, links, JS",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USE_COMMON": "yes",   # seed with common param names too
}
REQUIRED = ["TARGET"]

COMMON_PARAMS = [
    "id", "page", "q", "search", "query", "url", "path", "file", "view",
    "next", "redirect", "return", "callback", "action", "method", "lang",
    "sort", "order", "filter", "category", "cat", "tag", "type", "mode",
    "user", "username", "email", "name", "title", "desc", "content",
    "token", "key", "api_key", "access_token", "session", "debug",
    "test", "cmd", "exec", "command", "shell", "script", "src",
]

LINK_RE = re.compile(r'href=["\']([^"\']+)["\']', re.I)
FORM_RE = re.compile(r'<form[^>]*>.*?</form>', re.I | re.S)
INPUT_NAME_RE = re.compile(r'<input[^>]*name=["\']([^"\']+)["\']', re.I)
JS_PARAM_RE = re.compile(r'[?&]([a-zA-Z_][a-zA-Z0-9_]{1,30})=', re.I)


def _from_url(url):
    try:
        return list(urllib.parse.parse_qs(urllib.parse.urlparse(url).query).keys())
    except Exception:
        return []


def run(options, findings=None):
    target = options["TARGET"].strip()
    if not target.startswith("http"):
        target = "http://" + target
    use_common = options.get("USE_COMMON", "yes").lower() == "yes"

    client = get_client(findings.workspace if findings else "default")
    module("PARAMETER MINING")
    info(f"Target: {target}")

    r = client.get(target)
    if not r.ok:
        err(f"failed: {r.error}")
        return

    params = set()
    # 1. from target's own URL
    params.update(_from_url(target))

    # 2. from links
    for m in LINK_RE.finditer(r.body or ""):
        link = m.group(1)
        params.update(_from_url(link))
        # also mine ?param= in the raw URL string
        for pm in JS_PARAM_RE.finditer(link):
            params.add(pm.group(1))

    # 3. from form inputs
    for m in FORM_RE.finditer(r.body or ""):
        params.update(INPUT_NAME_RE.findall(m.group(0)))

    # 4. from inline JS
    for m in JS_PARAM_RE.finditer(r.body or ""):
        params.add(m.group(1))

    # 5. from any inline <script> blocks (same body scan covers it)
    params = {p for p in params if p and not p.startswith("_") and len(p) <= 40}

    if use_common:
        params.update(COMMON_PARAMS)

    if not params:
        warn("no params found")
        return

    info(f"mined {len(params)} parameter(s)")
    divider()

    sorted_params = sorted(params)
    for i, p in enumerate(sorted_params, 1):
        print(f"  {C.CYAN}{i:3}.{C.RESET} {p}")

    if findings:
        for p in sorted_params:
            findings.add_path(target, f"?{p}=")
        findings.add_vuln({
            "type": "params_mined",
            "url": target,
            "detail": f"{len(sorted_params)} parameters: {', '.join(sorted_params[:30])}",
        }, severity="INFO")

    divider()
    info("next: feed these into web_sqli / web_xss / web_lfi as ?PARAM=1")
    info(f"e.g.:  quick web_sqli '{target}?{sorted_params[0] if sorted_params else 'id'}=1'")
    success("param mining complete")
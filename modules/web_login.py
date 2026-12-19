# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_login.py — NEW FILE. Authenticated scanning foundation.
import urllib.parse
import re
import json
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_login",
    "category": "web",
    "description": "Log in and save session — other web modules then run authenticated",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USER": None,
    "PASSWORD": None,
    "USER_FIELD": "",
    "PASS_FIELD": "",
    "EXTRA_FIELDS": "",
    "LOGIN_URL": "",
    "SUCCESS_PATTERN": "",
    "FAIL_PATTERN": "",
    "METHOD": "auto",
    "TYPE": "auto",
    "DRY_RUN": "no",
    "TIMEOUT": "15",
}
REQUIRED = ["TARGET", "USER", "PASSWORD"]

SUCCESS_WORDS = ["logout", "dashboard", "welcome", "signed in", "logged in",
                 "my account", "profile", "sign out", "control panel"]
ERROR_WORDS = ["invalid", "incorrect", "wrong", "failed", "denied",
               "try again", "bad credentials", "do not match"]


def _csrf(body, cookies):
    for pat in [
        r'data-csrf=["\']([^"\']+)["\']',
        r'name=["\']_token["\'][^>]*value=["\']([^"\']+)["\']',
        r'name=["\']csrfmiddlewaretoken["\'][^>]*value=["\']([^"\']+)["\']',
        r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']',
    ]:
        m = re.search(pat, body or "", re.I)
        if m:
            return m.group(1)
    return cookies.get("XSRF-TOKEN", "")


def _detect_type(url, body, headers, cookies):
    low = (body or "").lower()
    cnames = {c.lower() for c in cookies}
    if "wire:snapshot" in low or "wire:id" in low:
        return "livewire"
    if "wp-login.php" in low or "wp-admin" in url:
        return "wordpress"
    if "_token" in body or "laravel_session" in cnames or any("xsrf-token" in n for n in cnames):
        return "laravel"
    if "csrfmiddlewaretoken" in body or "csrftoken" in cnames:
        return "django"
    if re.search(r"<form[^>]*>", body, re.I):
        return "plain"
    if "application/json" in (headers.get("Content-Type", "").lower() if headers else ""):
        return "api"
    return "unknown"


def _extract_form(body):
    forms = re.findall(r"<form[^>]*>.*?</form>", body or "", re.I | re.S)
    for f in forms:
        u = re.search(r'name=["\']([^"\']*(?:user|email|login|identifier)[^"\']*)["\']', f, re.I)
        p = re.search(r'name=["\']([^"\']*(?:pass|pwd)[^"\']*)["\']', f, re.I)
        if u and p:
            a = re.search(r'action=["\']([^"\']+)["\']', f, re.I)
            m = re.search(r'method=["\']([^"\']+)["\']', f, re.I)
            hidden = dict(re.findall(
                r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\']'
                r'[^>]*value=["\']([^"\']*)["\']', f, re.I))
            return {
                "action": a.group(1) if a else "",
                "method": (m.group(1).lower() if m else "post"),
                "user_field": u.group(1),
                "pass_field": p.group(1),
                "hidden": hidden,
            }
    return None


def _looks_logged_in(status, body, final, original, success_pat="", fail_pat=""):
    if status is None:
        return False
    low = (body or "").lower()
    if success_pat:
        try:
            if re.search(success_pat, body or "", re.I):
                return True
        except Exception:
            pass
    if fail_pat:
        try:
            if re.search(fail_pat, body or "", re.I):
                return False
        except Exception:
            pass
    if any(w in low for w in SUCCESS_WORDS) and not any(w in low for w in ERROR_WORDS):
        return True
    if final and original and final != original and "/login" not in final and "/signin" not in final:
        if status in (200, 302, 303):
            return True
    return False


def _save_session_cookies(client, findings, user, url):
    """Persist the current cookie jar to findings so other modules can use it."""
    if not findings:
        return
    cookies = client.cookies_dict()
    data = findings.data
    session = {
        "cookies": cookies,
        "user": user,
        "login_url": url,
        "saved_at": time.time(),
    }
    data["session_cookies"] = session
    findings._dirty = True
    findings.save()
    found(f"session saved — {len(cookies)} cookie(s) stored in findings")


def run(options, findings=None):
    target = options["TARGET"].strip()
    user = options["USER"]
    password = options["PASSWORD"]
    user_field = options.get("USER_FIELD", "").strip()
    pass_field = options.get("PASS_FIELD", "").strip()
    extra_fields = options.get("EXTRA_FIELDS", "").strip()
    login_url = options.get("LOGIN_URL", "").strip()
    success_pat = options.get("SUCCESS_PATTERN", "").strip()
    fail_pat = options.get("FAIL_PATTERN", "").strip()
    method_opt = options.get("METHOD", "auto").lower()
    type_opt = options.get("TYPE", "auto").lower()
    dry_run = options.get("DRY_RUN", "no").lower() == "yes"
    timeout = int(options.get("TIMEOUT", "15"))

    client = get_client(findings.workspace if findings else "default")
    module("WEB LOGIN")
    info(f"Target: {target}")
    info(f"User: {user}")
    if login_url:
        info(f"Login URL: {login_url}")
    if dry_run:
        warn("DRY_RUN — no requests will be sent")

    # fetch login page
    r = client.get(target, timeout=timeout)
    if not r.ok:
        err(f"could not reach target: {r.error}")
        return

    info(f"login page: HTTP {r.status}  ({len(r.body)}B)")
    cookies = client.cookies_dict()
    info(f"cookies: {', '.join(cookies.keys()) or '(none)'}")

    # determine type
    detected_type = _detect_type(r.url, r.body, r.headers, cookies)
    if type_opt != "auto":
        detected_type = type_opt
    info(f"login type: {C.BOLD}{detected_type}{C.RESET}")

    if dry_run:
        if detected_type == "plain":
            form = _extract_form(r.body)
            if form:
                info(f"form action: {form['action'] or target}")
                info(f"user field: {user_field or form['user_field']}")
                info(f"pass field: {pass_field or form['pass_field']}")
                info(f"hidden: {', '.join(form['hidden'].keys()) or '(none)'}")
        return

    # build submit target
    form = _extract_form(r.body)
    action = login_url or (urllib.parse.urljoin(r.url, form["action"]) if form and form["action"] else r.url)
    method = method_opt if method_opt in ("get", "post") else ((form["method"] if form else "post"))
    if method_opt == "auto":
        method = (form["method"] if form else "post")
    method = method.upper()

    uf = user_field or (form["user_field"] if form else "email")
    pf = pass_field or (form["pass_field"] if form else "password")
    info(f"will submit to: {action}  ({method})")
    info(f"fields: {uf}={user}  {pf}=***")

    # CSRF handling
    token = _csrf(r.body, cookies)
    xsrf = cookies.get("XSRF-TOKEN", "")

    # build payload
    data = {}
    if form:
        data.update(form["hidden"])
    if token:
        data.setdefault("_token", token)
        data.setdefault("csrfmiddlewaretoken", token)
    data[uf] = user
    data[pf] = password

    # extra fields (KEY=VAL,KEY2=VAL2)
    if extra_fields:
        for pair in extra_fields.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                data[k.strip()] = v.strip()

    headers = {}
    if xsrf:
        headers["X-XSRF-TOKEN"] = xsrf
    if token and detected_type == "laravel":
        headers["X-CSRF-TOKEN"] = token

    # execute
    try:
        if method == "GET":
            url = action + ("&" if "?" in action else "?") + urllib.parse.urlencode(data)
            r2 = client.get(url, headers=headers, timeout=timeout)
        else:
            encoded = urllib.parse.urlencode(data).encode()
            r2 = client.post(action, data=encoded, headers=headers, timeout=timeout)
    except Exception as e:
        err(f"login request failed: {e}")
        return

    info(f"response: HTTP {r2.status}  ({len(r2.body)}B)  final URL: {r2.url}")

    logged_in = _looks_logged_in(r2.status, r2.body, r2.url, r.url, success_pat, fail_pat)

    if logged_in:
        found(f"LOGIN SUCCESS — {user}")
        _save_session_cookies(client, findings, user, action)
        divider()
        success("authenticated session stored")
        info("next: run web modules — they will use the saved cookies automatically")
    else:
        err(f"login FAILED — server rejected {user}:{password}")
        # show hint
        low = (r2.body or "").lower()
        if any(w in low for w in ERROR_WORDS):
            warn("server returned an error word (invalid/wrong/denied) — check credentials or field names")
        if not form:
            info("no form was detected — if you know the field names, set USER_FIELD and PASS_FIELD")
        info("tip: set USER_FIELD / PASS_FIELD if auto-detection picked the wrong fields")

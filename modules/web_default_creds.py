# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_default_creds.py — REPLACE. Form discovery + cookie-aware, uses client.
import urllib.parse
import re
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_default_creds",
    "category": "web",
    "description": "Login form default creds — form discovery, cookie-aware",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "USER": "admin",
    "PASSWORDS": "admin,admin123,password,password123,123456,root,toor,letmein,welcome,qwerty,changeme",
    "DELAY": "0.5",
}
REQUIRED = ["TARGET"]

SUCCESS_WORDS = ["logout", "dashboard", "welcome", "signed in", "logged in",
                 "my account", "profile", "sign out"]
ERROR_WORDS = ["invalid", "incorrect", "wrong", "failed", "denied", "error",
               "not found", "bad credentials", "try again"]


def _find_form(client, base):
    r = client.get(base)
    if not r.ok:
        return None
    body = r.body
    forms = re.findall(r"<form[^>]*>.*?</form>", body, re.I | re.S)
    for f in forms:
        has_user = re.search(r'name=["\']([^"\']*(user|email|login)[^"\']*)["\']', f, re.I)
        has_pass = re.search(r'name=["\']([^"\']*(pass|pwd)[^"\']*)["\']', f, re.I)
        if has_user and has_pass:
            action = re.search(r'action=["\']([^"\']+)["\']', f, re.I)
            method = re.search(r'method=["\']([^"\']+)["\']', f, re.I)
            action_val = action.group(1) if action else base
            method_val = (method.group(1).lower() if method else "get")
            action_url = urllib.parse.urljoin(base, action_val)
            hidden = re.findall(
                r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\']'
                r'[^>]*value=["\']([^"\']*)["\']', f, re.I)
            return {
                "action": action_url,
                "method": method_val,
                "user_field": has_user.group(1),
                "pass_field": has_pass.group(1),
                "hidden": dict(hidden),
                "csrf": None,
            }
    return None


def _detect_csrf(body):
    for pat in [
        r'name=["\']_token["\'][^>]*value=["\']([^"\']+)["\']',
        r'name=["\']csrfmiddlewaretoken["\'][^>]*value=["\']([^"\']+)["\']',
        r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']',
    ]:
        m = re.search(pat, body or "", re.I)
        if m:
            return m.group(1)
    return None


def run(options, findings=None):
    target = options["TARGET"].strip()
    user = options["USER"]
    pwds = [p.strip() for p in options["PASSWORDS"].split(",") if p.strip()]
    delay = float(options.get("DELAY", "0.5"))

    client = get_client(findings.workspace if findings else "default")
    module("WEB DEFAULT CREDENTIALS")
    info(f"Target: {target}")
    info(f"Username: {user}  |  {len(pwds)} passwords")

    info("discovering login form...")
    form = _find_form(client, target)
    if not form:
        err("could not find login form with username/password fields")
        info("tip: point TARGET at /login or /signin directly")
        return

    info(f"form action: {form['action']} ({form['method']})")
    info(f"user field '{form['user_field']}', pass field '{form['pass_field']}'")
    if form["hidden"]:
        info(f"hidden fields: {', '.join(form['hidden'].keys())}")

    hits = 0
    for password in pwds:
        data = dict(form["hidden"])
        data[form["user_field"]] = user
        data[form["pass_field"]] = password
        encoded = urllib.parse.urlencode(data).encode()
        if form["method"] == "get":
            sep = "&" if "?" in form["action"] else "?"
            r = client.get(form["action"] + sep + encoded.decode())
        else:
            r = client.post(form["action"], data=encoded)
        if not r.ok:
            info(f"{user}:{password} — connection failed")
            time.sleep(delay)
            continue
        low = (r.body or "").lower()
        success_hint = any(w in low for w in SUCCESS_WORDS) and \
                       not any(w in low for w in ERROR_WORDS)
        if success_hint:
            found(f"LIKELY valid creds: {C.BOLD}{user}:{password}{C.RESET}")
            hits += 1
            if findings:
                findings.add_cred(user, password, target, service="form")
            break
        info(f"{user}:{password} — no")
        time.sleep(delay)

    divider()
    if hits:
        success(f"default creds test — {hits} candidate(s)")
    else:
        info(f"default creds test — none of {len(pwds)} accepted")
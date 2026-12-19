# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/util_encode.py — NEW FILE. Encode/decode utilities.
import urllib.parse
import base64
import binascii
import json
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "util_encode",
    "category": "util",
    "description": "Encode/decode — base64, URL, hex, JWT decode, HTML entities",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "INPUT": "",
    "OPERATION": "auto",   # auto | b64enc | b64dec | urlenc | urldec | hexenc | hexdec | jwt | htmlenc | htmlenc | file_b64
}
REQUIRED = ["INPUT"]


def _looks_b64(s):
    return bool(re.match(r"^[A-Za-z0-9+/=]+$", s.strip())) and len(s) % 4 == 0


def _looks_hex(s):
    return bool(re.match(r"^[0-9a-fA-F]+$", s.strip())) and len(s) % 2 == 0


def _looks_jwt(s):
    return s.count(".") == 2 and s.split(".")[0].startswith("eyJ")


def _decode_jwt(tok):
    parts = tok.split(".")
    if len(parts) != 3:
        return None
    out = {}
    for i, name in enumerate(("header", "payload")):
        pad = parts[i] + "=" * ((4 - len(parts[i]) % 4) % 4)
        try:
            out[name] = json.loads(base64.urlsafe_b64decode(pad))
        except Exception:
            out[name] = f"<not decodable: {parts[i][:40]}>"
    out["signature"] = parts[2][:40] + ("..." if len(parts[2]) > 40 else "")
    return out


def run(options, findings=None):
    text = options["INPUT"]
    op = options.get("OPERATION", "auto").lower()

    module("ENCODE / DECODE")
    info(f"Input: {text[:100]}")

    if op == "auto":
        # detect what it is
        if _looks_jwt(text):
            op = "jwt"
            info("detected: JWT")
        elif _looks_b64(text):
            op = "b64dec"
            info("detected: base64-encoded")
        elif _looks_hex(text):
            op = "hexdec"
            info("detected: hex-encoded")
        elif "%" in text:
            op = "urldec"
            info("detected: URL-encoded")
        else:
            op = "b64enc"
            info("no pattern — will base64-encode by default")
            info("tip: set OPERATION explicitly: b64enc | b64dec | urlenc | urldec | hexenc | hexdec | jwt")

    divider()
    try:
        if op == "b64enc":
            result = base64.b64encode(text.encode()).decode()
        elif op == "b64dec":
            pad = text + "=" * ((4 - len(text) % 4) % 4)
            result = base64.b64decode(pad).decode("utf-8", "ignore")
        elif op == "urlenc":
            result = urllib.parse.quote(text, safe="")
        elif op == "urldec":
            result = urllib.parse.unquote(text)
        elif op == "hexenc":
            result = binascii.hexlify(text.encode()).decode()
        elif op == "hexdec":
            result = binascii.unhexlify(text).decode("utf-8", "ignore")
        elif op == "jwt":
            d = _decode_jwt(text)
            if not d:
                err("input is not a valid JWT")
                return
            info("JWT parts:")
            for k, v in d.items():
                print(f"  {C.CYAN}{k}{C.RESET}:")
                print(f"    {v}")
            return
        elif op == "htmlenc":
            import html
            result = html.escape(text)
        elif op == "htmlenc":
            import html
            result = html.unescape(text)
        elif op == "file_b64":
            # treat input as a path
            import os
            if not os.path.isfile(text):
                err(f"file not found: {text}")
                return
            with open(text, "rb") as f:
                result = base64.b64encode(f.read()).decode()
        else:
            err(f"unknown operation: {op}")
            return
    except Exception as e:
        err(f"{op} error: {e}")
        return

    info(f"result:")
    print(f"  {C.GREEN}{result[:500]}{C.RESET}")
    if len(result) > 500:
        info(f"  ({len(result)} chars)")
    divider()
    success("done")

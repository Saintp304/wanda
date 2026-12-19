# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/util_payload_encode.py — NEW FILE. Payload encoding for filter bypass.
import urllib.parse
import base64
import binascii
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "util_payload_encode",
    "category": "util",
    "description": "Payload encoding — URL, base64, hex, XOR, double, unicode",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "PAYLOAD": "",
    "METHOD": "all",      # all | url | url_double | b64 | hex | xor | unicode | null
    "XOR_KEY": "0x42",
}
REQUIRED = ["PAYLOAD"]


def _url_enc(s):
    return urllib.parse.quote(s, safe="")


def _url_double(s):
    return urllib.parse.quote(urllib.parse.quote(s, safe=""), safe="")


def _b64(s):
    return base64.b64encode(s.encode()).decode()


def _hex(s):
    return binascii.hexlify(s.encode()).decode()


def _xor(s, key):
    k = int(key, 16) if key.startswith("0x") else int(key)
    out = []
    for ch in s:
        b = ord(ch) ^ k
        out.append(f"{b:02x}")
    return "".join(out)


def _unicode(s):
    return "".join(f"\\u{ord(ch):04x}" for ch in s)


def _null_byte(s):
    """Insert %00 between chars — filter bypass."""
    return "%00".join(s.split(""))


def run(options, findings=None):
    payload = options["PAYLOAD"]
    method = options.get("METHOD", "all").lower()
    xor_key = options.get("XOR_KEY", "0x42")

    module("PAYLOAD ENCODING")
    info(f"Input: {payload[:100]}")
    info(f"Method: {method}")

    methods = {}
    if method in ("all", "url"):
        methods["URL"] = _url_enc(payload)
    if method in ("all", "url_double"):
        methods["URL double"] = _url_double(payload)
    if method in ("all", "b64", "base64"):
        methods["base64"] = _b64(payload)
    if method in ("all", "hex"):
        methods["hex"] = _hex(payload)
    if method in ("all", "xor"):
        methods["XOR"] = _xor(payload, xor_key)
    if method in ("all", "unicode"):
        methods["unicode"] = _unicode(payload)
    if method in ("all", "null"):
        methods["null-injected"] = _null_byte(payload)

    divider()
    if not methods:
        err("no valid method matched")
        info("available: url | url_double | b64 | hex | xor | unicode | null | all")
        return

    for name, encoded in methods.items():
        print(f"\n{C.CYAN}{name}{C.RESET}")
        print(f"  {C.GREEN}{encoded}{C.RESET}")
        if len(encoded) > 200:
            info(f"  ({len(encoded)} chars)")

    divider()
    success(f"encoded {len(methods)} variant(s)")

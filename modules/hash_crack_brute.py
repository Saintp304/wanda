# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/hash_crack_brute.py — NEW FILE. Pure brute-force (mask-based).
import hashlib
import re
import itertools
import time
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "hash_crack_brute",
    "category": "creds",
    "description": "Brute-force crack — tries all combinations (slow but thorough)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "HASH": "",
    "HASH_TYPE": "auto",
    "CHARSET": "abcdefghijklmnopqrstuvwxyz0123456789",
    "MIN_LEN": "1",
    "MAX_LEN": "5",
    "MAX_ATTEMPTS": "1000000",
    "PREFIX": "",
}
REQUIRED = ["HASH"]


def _hash_val(plaintext, htype):
    h = plaintext.encode("utf-8", "ignore")
    if htype == "md5": return hashlib.md5(h).hexdigest()
    if htype == "sha1": return hashlib.sha1(h).hexdigest()
    if htype == "sha256": return hashlib.sha256(h).hexdigest()
    if htype == "sha512": return hashlib.sha512(h).hexdigest()
    if htype == "ntlm": return hashlib.new("md4", plaintext.encode("utf-16le")).hexdigest()
    return None


def _detect_hash_type(h):
    if re.match(r"^\$2[aby]\$", h): return "bcrypt"
    if len(h) == 32 and re.match(r"^[a-f0-9]+$", h, re.I): return "md5"
    if len(h) == 40 and re.match(r"^[a-f0-9]+$", h, re.I): return "sha1"
    if len(h) == 64 and re.match(r"^[a-f0-9]+$", h, re.I): return "sha256"
    if len(h) == 128 and re.match(r"^[a-f0-9]+$", h, re.I): return "sha512"
    return "md5"


def run(options, findings=None):
    h = options["HASH"].strip()
    htype = options.get("HASH_TYPE", "auto").lower()
    charset = options.get("CHARSET", "abcdefghijklmnopqrstuvwxyz0123456789")
    min_len = int(options.get("MIN_LEN", "1"))
    max_len = int(options.get("MAX_LEN", "5"))
    max_attempts = int(options.get("MAX_ATTEMPTS", "1000000"))
    prefix = options.get("PREFIX", "")

    module("HASH BRUTE FORCE")
    if htype == "auto":
        htype = _detect_hash_type(h)
    info(f"Hash type: {htype}")
    info(f"Charset: {len(charset)} chars  |  Lengths {min_len}–{max_len}")
    info(f"Max attempts: {max_attempts}")

    if htype == "bcrypt":
        err("bcrypt is too slow for brute force — use hash_crack_dict")
        return

    target = h.lower()
    start = time.time()
    attempts = 0
    found_val = None

    for length in range(min_len, max_len + 1):
        info(f"trying length {length}...")
        for combo in itertools.product(charset, repeat=length):
            attempts += 1
            if attempts > max_attempts:
                break
            cand = prefix + "".join(combo)
            if _hash_val(cand, htype).lower() == target:
                found_val = cand
                break
            # progress every 100k
            if attempts % 100000 == 0:
                elapsed = time.time() - start
                rate = attempts / max(1, elapsed)
                info(f"  {attempts} attempts  ({rate:.0f}/s)")
        if found_val:
            break
        if attempts >= max_attempts:
            break

    elapsed = time.time() - start

    divider()
    if found_val:
        found(f"CRACKED: {found_val}")
        if findings:
            findings.add_cred("hash", found_val, h[:32], service=f"{htype}_brute")
    else:
        warn(f"not found in {attempts} attempts ({elapsed:.1f}s)")
        info("increase MAX_LEN, MAX_ATTEMPTS, or CHARSET size")
        info("tip: pure brute force is SLOW — try hash_crack_dict first")

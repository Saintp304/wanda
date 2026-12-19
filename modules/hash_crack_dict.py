# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/hash_crack_dict.py — NEW FILE. Dictionary attack with hashcat-style rules.
import hashlib
import re
import os
import time
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "hash_crack_dict",
    "category": "creds",
    "description": "Dictionary attack against hashes with rules (append digits, capitalize, etc)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "HASH": "",
    "FILE": "",            # file with hashes (one per line)
    "HASH_TYPE": "auto",   # auto | md5 | sha1 | sha256 | sha512 | ntlm | bcrypt
    "WORDLIST": "/data/data/com.termux/files/home/rockyou.txt",
    "RULES": "yes",        # yes = apply word mutations
    "SHOW_BAR": "yes",     # yes = show progress bar
}
REQUIRED = []


def _hash_val(plaintext, htype):
    h = plaintext.encode("utf-8", "ignore")
    if htype == "md5": return hashlib.md5(h).hexdigest()
    if htype == "sha1": return hashlib.sha1(h).hexdigest()
    if htype == "sha256": return hashlib.sha256(h).hexdigest()
    if htype == "sha512": return hashlib.sha512(h).hexdigest()
    if htype == "ntlm": return hashlib.new("md4", plaintext.encode("utf-16le")).hexdigest()
    return None


def _detect_hash_type(h):
    if re.match(r"^\$2[aby]\$", h):
        return "bcrypt"
    if len(h) == 32 and re.match(r"^[a-f0-9]+$", h, re.I):
        return "md5"
    if len(h) == 40 and re.match(r"^[a-f0-9]+$", h, re.I):
        return "sha1"
    if len(h) == 64 and re.match(r"^[a-f0-9]+$", h, re.I):
        return "sha256"
    if len(h) == 128 and re.match(r"^[a-f0-9]+$", h, re.I):
        return "sha512"
    return "md5"


def _rule_variants(word):
    """Generate hashcat-style variants of a word."""
    yield word
    yield word + "1"
    yield word + "12"
    yield word + "123"
    yield word + "1234"
    yield word + "2020"
    yield word + "2021"
    yield word + "2022"
    yield word + "2023"
    yield word + "2024"
    yield word + "2025"
    yield word + "!"
    yield word + "!!"
    yield word + "@"
    yield word + "#"
    yield word.capitalize()
    yield word.upper()
    yield word.lower()
    yield word + "1!"
    yield word + "@123"
    yield word + "123!"
    yield word + "_123"
    yield "1" + word
    yield word[::-1]
    # capitalized + digit
    cap = word.capitalize()
    yield cap + "1"
    yield cap + "123"
    yield cap + "1234"
    yield cap + "2023"


def _try_bcrypt(h, word):
    try:
        import bcrypt
        try:
            return bcrypt.checkpw(word.encode(), h.encode())
        except Exception:
            return False
    except ImportError:
        return None  # bcrypt module not installed


def run(options, findings=None):
    hash_str = options.get("HASH", "").strip()
    file_path = options.get("FILE", "").strip()
    htype = options.get("HASH_TYPE", "auto").lower()
    wordlist = os.path.expanduser(options.get("WORDLIST", "").strip())
    rules = options.get("RULES", "yes").lower() == "yes"

    module("HASH DICTIONARY CRACK")
    if not hash_str and not file_path:
        err("no HASH or FILE given")
        return

    # collect hashes
    hashes = []
    if hash_str:
        hashes.append(hash_str)
    if file_path:
        try:
            with open(file_path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        hashes.append(line)
            info(f"loaded {len(hashes)} hashes from {file_path}")
        except Exception as e:
            err(f"file error: {e}")
            return

    # load wordlist
    if not os.path.isfile(wordlist):
        err(f"wordlist not found: {wordlist}")
        info("set WORDLIST=/path/to/wordlist.txt")
        return
    try:
        with open(wordlist, "r", encoding="latin-1") as f:
            words = [w.strip() for w in f if w.strip() and not w.startswith("#")]
    except Exception as e:
        err(f"wordlist read error: {e}")
        return

    info(f"wordlist: {len(words)} word(s)")
    if not words:
        err("wordlist empty")
        return

    divider()
    # detect hash types for each
    hashes_to_try = []
    for h in hashes:
        if htype == "auto":
            detected = _detect_hash_type(h)
        else:
            detected = htype
        hashes_to_try.append((h, detected))

    for h, dt in hashes_to_try:
        info(f"target hash: {h[:40]}...  type={dt}")

    divider()
    found_map = {}
    start = time.time()
    total_words = 0

    for h, dt in hashes_to_try:
        if dt == "bcrypt":
            bcrypt_available = _try_bcrypt(h, "test")  # returns True/False/None
            if bcrypt_available is None:
                warn(f"bcrypt hash detected but python bcrypt module not installed")
                warn(f"  install: pip install bcrypt")
                info(f"  skipping {h[:20]}...")
                continue
            info(f"cracking bcrypt (SLOW — 1-5 per second)")
        target_lower = h.lower() if dt != "bcrypt" else h

        # build the candidate stream
        for word in words:
            candidates = list(_rule_variants(word)) if rules else [word]
            for cand in candidates:
                total_words += 1
                if dt == "bcrypt":
                    ok = _try_bcrypt(h, cand)
                else:
                    got = _hash_val(cand, dt)
                    ok = got and got.lower() == target_lower
                if ok:
                    found(f"CRACKED: {h[:32]}... = {C.BOLD}{cand}{C.RESET}")
                    found_map[h] = cand
                    if findings:
                        findings.add_cred("hash", cand, h[:32], service=f"{dt}_crack")
                    break
            if h in found_map:
                break

    elapsed = time.time() - start

    divider()
    if found_map:
        success(f"cracked {len(found_map)}/{len(hashes)} in {elapsed:.1f}s ({total_words} attempts)")
        for h, pw in found_map.items():
            print(f"  {C.CYAN}{h[:40]}{C.RESET} = {C.GREEN}{pw}{C.RESET}")
    else:
        warn(f"no hashes cracked in {elapsed:.1f}s ({total_words} attempts)")
        info("try: bigger wordlist | RULES=yes | hash_brute for short passwords")

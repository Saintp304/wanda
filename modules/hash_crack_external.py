# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/hash_crack_external.py — NEW FILE. Shell out to hashcat/john if available.
import subprocess
import os
import shutil
import tempfile
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "hash_crack_external",
    "category": "creds",
    "description": "Shell out to hashcat/john if installed (fast GPU/CPU cracking)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "HASH": "",
    "FILE": "",
    "HASH_TYPE": "auto",
    "WORDLIST": "/data/data/com.termux/files/home/rockyou.txt",
    "TOOL": "auto",         # auto | hashcat | john
    "MODE": "dict",         # dict | mask | external
    "MASK": "?a?a?a?a?a",   # for mask mode
    "TIMEOUT": "600",
}
REQUIRED = []

# hashcat mode IDs for common types
HASHCAT_MODES = {
    "md5": "0",
    "sha1": "100",
    "sha256": "1400",
    "sha512": "1700",
    "ntlm": "1000",
    "bcrypt": "3200",
    "mysql": "200",
    "postgres": "2410",
    "md5crypt": "500",
    "sha256crypt": "7400",
    "sha512crypt": "1800",
    "wordpress": "400",
    "drupal7": "7900",
    "joomla": "11",
    "phpass": "400",
    "ldap_ssha": "111",
}

JOHN_FORMATS = {
    "md5": "raw-md5",
    "sha1": "raw-sha1",
    "sha256": "raw-sha256",
    "sha512": "raw-sha512",
    "ntlm": "nt",
    "bcrypt": "bcrypt",
    "wordpress": "phpass",
    "md5crypt": "md5crypt",
    "sha256crypt": "sha256crypt",
    "sha512crypt": "sha512crypt",
}


def _find_tool(preferred):
    for name in (preferred, "hashcat", "john"):
        path = shutil.which(name)
        if path:
            return path, name
    return None, None


def _detect_hash_type(h):
    if h.startswith("$2"): return "bcrypt"
    if h.startswith("$P$"): return "wordpress"
    if h.startswith("$1$"): return "md5crypt"
    if h.startswith("$5$"): return "sha256crypt"
    if h.startswith("$6$"): return "sha512crypt"
    if len(h) == 32 and all(c in "0123456789abcdefABCDEF" for c in h): return "md5"
    if len(h) == 40 and all(c in "0123456789abcdefABCDEF" for c in h): return "sha1"
    if len(h) == 64 and all(c in "0123456789abcdefABCDEF" for c in h): return "sha256"
    if len(h) == 128 and all(c in "0123456789abcdefABCDEF" for c in h): return "sha512"
    return "md5"


def _run_hashcat(hashcat, hash_file, htype, wordlist, mode, mask, timeout):
    mode_id = HASHCAT_MODES.get(htype)
    if not mode_id:
        err(f"hashcat: no mode id for {htype}")
        return None
    cmd = [hashcat, "-m", mode_id, "-a"]
    if mode == "dict":
        cmd += ["0", hash_file, wordlist]
    elif mode == "mask":
        cmd += ["3", hash_file, mask]
    else:
        err("hashcat mode must be dict or mask")
        return None
    info(f"hashcat cmd: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout
    except subprocess.TimeoutExpired:
        warn(f"hashcat timed out after {timeout}s")
        return None
    except Exception as e:
        err(f"hashcat error: {e}")
        return None


def _run_john(john, hash_file, htype, wordlist, timeout):
    fmt = JOHN_FORMATS.get(htype)
    if not fmt:
        err(f"john: no format for {htype}")
        return None
    cmd = [john, f"--format={fmt}", f"--wordlist={wordlist}", hash_file]
    info(f"john cmd: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout
    except subprocess.TimeoutExpired:
        warn(f"john timed out after {timeout}s")
        return None
    except Exception as e:
        err(f"john error: {e}")
        return None


def run(options, findings=None):
    hash_str = options.get("HASH", "").strip()
    file_path = options.get("FILE", "").strip()
    htype = options.get("HASH_TYPE", "auto").lower()
    wordlist = os.path.expanduser(options.get("WORDLIST", ""))
    tool_pref = options.get("TOOL", "auto").lower()
    mode = options.get("MODE", "dict").lower()
    mask = options.get("MASK", "?a?a?a?a?a")
    timeout = int(options.get("TIMEOUT", "600"))

    module("HASH CRACK EXTERNAL")

    tool_path, tool_name = _find_tool(tool_pref)
    if not tool_path:
        err("neither hashcat nor john found on PATH")
        info("install: pkg install hashcat  (or: apt install hashcat john)")
        info("fallback: use hash_crack_dict or hash_crack_brute (pure python)")
        return

    info(f"tool: {tool_name}  at {tool_path}")

    # write hashes to temp file
    hashes = []
    if hash_str:
        hashes.append(hash_str)
    if file_path:
        try:
            with open(file_path) as f:
                hashes.extend(l.strip() for l in f if l.strip())
        except Exception as e:
            err(f"file error: {e}")
            return

    if not hashes:
        err("no HASH or FILE given")
        return

    if htype == "auto":
        htype = _detect_hash_type(hashes[0])
    info(f"hash type: {htype}")
    info(f"count: {len(hashes)} hash(es)")
    info(f"mode: {mode}")

    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    tmp.write("\n".join(hashes))
    tmp.close()
    hash_file = tmp.name

    try:
        if tool_name == "hashcat":
            output = _run_hashcat(tool_path, hash_file, htype, wordlist, mode, mask, timeout)
        else:
            output = _run_john(tool_path, hash_file, htype, wordlist, timeout)

        divider()
        if output:
            # try to find cracked passwords in output
            import re
            matches = re.findall(r"([a-fA-F0-9]{32,128}):([^\s]+)", output)
            if matches:
                for h, pw in matches:
                    found(f"CRACKED: {h[:32]}... = {pw}")
                    if findings:
                        findings.add_cred("hash", pw, h[:32], service=f"{htype}_{tool_name}")
                success(f"external crack — {len(matches)} cracked")
            else:
                info(f"{tool_name} ran — check output below")
                print(output[:2000])
                info(f"full output saved to: {hash_file}")
                info("run manually: hashcat -m <id> ... OR john --show <file>")
        else:
            warn(f"{tool_name} produced no output")
            info("try: check if tool installed properly, or wordlist exists")
    finally:
        try:
            # keep hash_file if it has cracked data
            pass
        except Exception:
            pass

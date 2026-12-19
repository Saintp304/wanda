# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/hash_identify.py — NEW FILE. Identify hash type from string.
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "hash_identify",
    "category": "creds",
    "description": "Identify hash type from format/length — md5, sha, bcrypt, ntlm, etc",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "HASH": "",
    "FILE": "",           # optional: read hashes from file (one per line)
    "SHOW_ALL": "no",     # yes = show all possible matches, not just top guess
}
REQUIRED = []

# (name, regex, length, description)
PATTERNS = [
    ("MD5", r"^[a-f0-9]{32}$", 32, "MD5 (128-bit)"),
    ("SHA1", r"^[a-f0-9]{40}$", 40, "SHA-1 (160-bit)"),
    ("SHA224", r"^[a-f0-9]{56}$", 56, "SHA-224"),
    ("SHA256", r"^[a-f0-9]{64}$", 64, "SHA-256"),
    ("SHA384", r"^[a-f0-9]{96}$", 96, "SHA-384"),
    ("SHA512", r"^[a-f0-9]{128}$", 128, "SHA-512"),
    ("NTLM", r"^[a-f0-9]{32}$", 32, "NTLM (Windows)"),
    ("MD4", r"^[a-f0-9]{32}$", 32, "MD4"),
    ("SHA3-256", r"^[a-f0-9]{64}$", 64, "SHA3-256"),
    ("BLAKE2b-256", r"^[a-f0-9]{64}$", 64, "BLAKE2b"),
    ("bcrypt", r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", 60, "bcrypt ($2a/$2b/$2y)"),
    ("scrypt", r"^\$scrypt\$", 0, "scrypt"),
    ("argon2", r"^\$argon2[id]\$", 0, "Argon2"),
    ("sha512crypt", r"^\$6\$", 0, "SHA-512 crypt (Linux)"),
    ("sha256crypt", r"^\$5\$", 0, "SHA-256 crypt"),
    ("md5crypt", r"^\$1\$", 0, "MD5 crypt"),
    ("PHPass", r"^\$P\$", 34, "PHPass (WordPress)"),
    ("SHA-1 (base64)", r"^[A-Za-z0-9+/]{27}=$", 28, "SHA-1 base64"),
    ("MD5 (base64)", r"^[A-Za-z0-9+/]{22}==$", 24, "MD5 base64"),
    ("MySQL 4.1+", r"^\*[A-F0-9]{40}$", 41, "MySQL native (SHA1 double)"),
    ("MySQL 3.x", r"^[a-f0-9]{16}$", 16, "MySQL old (16 hex)"),
    ("LDAP {SSHA}", r"^\{SSHA\}", 0, "LDAP SSHA"),
    ("LDAP {SHA}", r"^\{SHA\}", 0, "LDAP SHA"),
    ("LDAP {MD5}", r"^\{MD5\}", 0, "LDAP MD5"),
    ("NTLMv2", r"^[A-Za-z0-9+/=]+$", 0, "NTLMv2 (various)"),
    ("JWT", r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$", 0, "JWT (JSON Web Token)"),
    ("SSH private key", r"^-----BEGIN", 0, "SSH / RSA / DSA key"),
    ("Cisco type 5", r"^\$1\$[a-z0-9]+\$[./A-Za-z0-9]{22}$", 0, "Cisco type 5"),
    ("Cisco type 7", r"^[0-9]{4}[0-9A-Fa-f]{0,10}$", 0, "Cisco type 7 (weak)"),
    ("Microsoft LM", r"^[a-f0-9]{32}$", 32, "LM hash"),
]


def _analyze(hash_str):
    h = hash_str.strip()
    if not h:
        return []
    results = []
    for name, pat, length, desc in PATTERNS:
        if length and len(h) != length:
            continue
        if re.match(pat, h, re.I):
            results.append((name, desc, len(h)))
    return results


def _classify(hash_str):
    """Return top guess + alternatives."""
    h = hash_str.strip()
    if not h:
        return None, []
    all_match = _analyze(h)
    if not all_match:
        # heuristic — try to match by length only
        by_len = {32: "MD5/SHA1/MD4/NTLM", 40: "SHA1/RIPEMD160", 64: "SHA256/SHA3",
                  128: "SHA512"}
        guess = by_len.get(len(h))
        if guess:
            return f"unknown — length suggests {guess}", []
        return "unknown hash type", []
    # sort — prefer more specific (bcrypt before md5, JWT before generic)
    priority = ["bcrypt", "argon2", "scrypt", "sha512crypt", "sha256crypt",
                "md5crypt", "PHPass", "MySQL 4.1+", "MySQL 3.x",
                "JWT", "SSH private key", "LDAP", "Cisco",
                "SHA512", "SHA384", "SHA256", "SHA224", "SHA1",
                "MD5", "NTLM", "MD4"]
    ordered = sorted(all_match, key=lambda x: (priority.index(x[0]) if x[0] in priority else 999, x[0]))
    return ordered[0][0], all_match


def run(options, findings=None):
    hash_str = options.get("HASH", "").strip()
    file_path = options.get("FILE", "").strip()
    show_all = options.get("SHOW_ALL", "no").lower() == "yes"

    module("HASH IDENTIFY")

    if not hash_str and not file_path:
        err("no HASH or FILE given")
        info("example: quick hash_identify '' HASH=5d41402abc4b2a76b9719d911017c592")
        return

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
            info(f"loaded {len(hashes)} hash(es) from {file_path}")
        except Exception as e:
            err(f"file error: {e}")
            return

    divider()
    for h in hashes:
        top, all_m = _classify(h)
        if not all_m and not top:
            info(f"  {h[:50]}...  — unknown")
            continue
        print(f"\n{C.CYAN}{h[:80]}{'...' if len(h) > 80 else ''}{C.RESET}")
        print(f"  best guess:  {C.GREEN}{top}{C.RESET}")
        if show_all and len(all_m) > 1:
            print(f"  all matches:")
            for name, desc, length in all_m:
                print(f"    - {name} ({length} chars) — {desc}")
        if findings and top and top != "unknown hash type":
            # save as a finding under the current workspace
            try:
                findings.add_vuln({
                    "type": "hash_identified",
                    "detail": f"{top} — {h[:40]}",
                    "hash_sample": h[:80],
                }, severity="INFO")
            except Exception:
                pass

    divider()
    success("hash identification complete")

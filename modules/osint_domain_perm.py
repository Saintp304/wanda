# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_domain_perm.py — NEW FILE. Domain permutations (typosquatting).
import socket
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_domain_perm",
    "category": "recon",
    "description": "Domain permutations — typosquatting, homoglyphs, TLD variants",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "THREADS": "30",
    "TIMEOUT": "3",
    "CHECK_ACTIVE": "yes",
    "MAX_CHECKS": "200",
}
REQUIRED = ["DOMAIN"]


def _generate_perms(domain):
    """Generate typosquatting + lookalike domains."""
    parts = domain.split(".")
    if len(parts) < 2:
        return []
    name = parts[0]
    tld = ".".join(parts[1:])
    perms = set()

    # 1. TLD variations
    for other_tld in ["com", "net", "org", "io", "co", "info", "biz",
                       "app", "dev", "cloud", "tech", "xyz", "ru", "cn",
                       "tk", "ml", "ga", "cf", "top"]:
        if other_tld != tld:
            perms.add(f"{name}.{other_tld}")

    # 2. Character insertions
    for i in range(len(name)):
        for c in "abcdefghijklmnopqrstuvwxyz":
            if c != name[i]:
                new_name = name[:i] + c + name[i+1:]
                perms.add(f"{new_name}.{tld}")

    # 3. Character deletions
    for i in range(len(name)):
        if len(name) > 2:
            perms.add(f"{name[:i] + name[i+1:]}.{tld}")

    # 4. Character duplicates
    for i in range(len(name)):
        perms.add(f"{name[:i] + name[i] * 2 + name[i+1:]}.{tld}")

    # 5. Character swaps (adjacent)
    for i in range(len(name) - 1):
        if name[i] != name[i+1]:
            perms.add(f"{name[:i] + name[i+1] + name[i] + name[i+2:]}.{tld}")

    # 6. Homoglyphs (common lookalikes)
    homoglyphs = {
        "a": ["4", "@"],
        "e": ["3"],
        "i": ["1", "l"],
        "l": ["1", "i"],
        "o": ["0"],
        "s": ["5", "$"],
        "t": ["7"],
        "b": ["8"],
        "g": ["9"],
        "m": ["rn"],
        "w": ["vv"],
        "n": ["nn"],
    }
    for i, ch in enumerate(name):
        if ch in homoglyphs:
            for h in homoglyphs[ch]:
                perms.add(f"{name[:i] + h + name[i+1:]}.{tld}")

    # 7. Hyphen insertion
    for i in range(1, len(name)):
        perms.add(f"{name[:i]}-{name[i:]}.{tld}")

    # 8. Prefix/suffix mutations
    for prefix in ["my", "go", "get", "the", "e", "i"]:
        perms.add(f"{prefix}{name}.{tld}")
    for suffix in ["s", "shop", "store", "site", "online", "app", "web", "cloud"]:
        perms.add(f"{name}{suffix}.{tld}")

    return [p for p in perms if p != domain][:200]


def _resolve(host):
    try:
        return host, socket.gethostbyname(host)
    except Exception:
        return None


def run(options, findings=None):
    domain = options["DOMAIN"].strip().lower()
    threads = int(options.get("THREADS", "30"))
    timeout = int(options.get("TIMEOUT", "3"))
    check_active = options.get("CHECK_ACTIVE", "yes").lower() == "yes"
    max_checks = int(options.get("MAX_CHECKS", "200"))

    module("DOMAIN PERMUTATIONS")
    info(f"Domain: {domain}")

    perms = _generate_perms(domain)
    info(f"generated {len(perms)} permutation(s)")
    info(f"check active: {check_active}")

    if not check_active:
        divider()
        info("inactive permutations (not checking DNS):")
        for p in perms[:50]:
            print(f"  {C.CYAN}{p}{C.RESET}")
        if len(perms) > 50:
            info(f"... +{len(perms) - 50} more")
        divider()
        success("domain permutation list generated")
        return

    divider()
    info("resolving permutations...")

    live = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(lambda h: _resolve(h), perms[:max_checks]):
            if res:
                host, ip = res
                live.append((host, ip))
                found(f"  ACTIVE: {host} → {ip}")
                if findings:
                    findings.add_host(host)
                    findings.add_vuln({
                        "type": "domain_permutation",
                        "url": host,
                        "detail": f"typosquatting variant active — {ip}",
                    }, severity="MEDIUM")

    divider()
    if live:
        success(f"found {len(live)}/{min(len(perms), max_checks)} active permutation(s)")
    else:
        info(f"no active permutations found ({min(len(perms), max_checks)} checked)")

# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

import os


def in_scope(target, workspace="default"):
    scope_file = f"workspaces/{workspace}/scope.txt"
    entries = []
    if os.path.isfile(scope_file):
        with open(scope_file) as f:
            entries = [l.strip() for l in f if l.strip() and not l.startswith("#")]

    if target in ("localhost", "127.0.0.1", "::1"):
        return True
    for prefix in ("10.", "192.168."):
        if target.startswith(prefix):
            return True
    for n in range(16, 32):
        if target.startswith(f"172.{n}."):
            return True

    for e in entries:
        if target == e or target.endswith("." + e) or target.startswith(e + ":"):
            return True
    return False


def list_scope(workspace="default"):
    scope_file = f"workspaces/{workspace}/scope.txt"
    if not os.path.isfile(scope_file):
        return []
    with open(scope_file) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/session_read.py — REPLACE. Live tail with byte offset, since-last marker.
import os

from core.colors import emit, C

MODULE_INFO = {
    "name": "session_read",
    "category": "session",
    "description": "Read buffered output from a session — tail, since-offset",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "SESSION_ID": "",
    "TAIL": "4000",
    "SINCE_OFFSET": "",  # optional int; if set, read from that byte offset
}
REQUIRED = ["SESSION_ID"]


def _find_out(sid):
    base = "workspaces"
    if not os.path.isdir(base):
        return None
    for ws in os.listdir(base):
        p = f"{base}/{ws}/sessions/{sid}.out"
        if os.path.isfile(p):
            return p
    return None


def run(options, findings=None):
    sid = options["SESSION_ID"].strip()
    tail = int(options.get("TAIL", "4000"))
    since = options.get("SINCE_OFFSET", "").strip()

    p = _find_out(sid)
    if not p:
        emit(f"[-] no output file for session '{sid}'")
        return

    size = os.path.getsize(p)
    emit(f"[*] session {sid} output file: {size} bytes total")

    with open(p, "rb") as f:
        if since:
            try:
                off = int(since)
                f.seek(off)
                data = f.read()
                emit(f"[*] reading from offset {off} → {len(data)} new bytes")
            except Exception:
                emit("[-] invalid SINCE_OFFSET — showing tail")
                f.seek(max(0, size - tail))
                data = f.read()
        else:
            if size > tail:
                f.seek(size - tail)
            data = f.read()

    if not data:
        emit("[*] (no new data)")
        return

    emit(f"[*] last {len(data)} bytes:")
    emit(data.decode("utf-8", "ignore"))
    emit(f"[*] next: use SINCE_OFFSET={size} to read only new bytes")
# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/cred_mongodb_unauth.py — NEW FILE. MongoDB unauth check via wire protocol.
import socket
import struct
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "cred_mongodb_unauth",
    "category": "creds",
    "description": "MongoDB unauthenticated check — attempts unauth isMaster",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"RHOST": None, "RPORT": "27017", "TIMEOUT": "5"}
REQUIRED = ["RHOST"]


def _op_msg(msg_doc):
    """Build an OP_MSG payload — MongoDB wire protocol."""
    import bson  # requires pymongo
    body = bson.encode(msg_doc)
    # OP_MSG = 2013, flag_bits = 0, section kind 0
    payload = struct.pack("<I", 0) + b"\x00" + body
    header = struct.pack("<iiii", 16 + len(payload), 1, 0, 2013)
    return header + payload


def _read_reply(sock, timeout=5):
    sock.settimeout(timeout)
    try:
        hdr = sock.recv(16)
        if len(hdr) < 16:
            return None
        msglen, reqid, resp_to, opcode = struct.unpack("<iiii", hdr)
        rest = b""
        remaining = msglen - 16
        while len(rest) < remaining:
            chunk = sock.recv(remaining - len(rest))
            if not chunk:
                break
            rest += chunk
        return rest
    except Exception:
        return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    port = int(options.get("RPORT", "27017"))
    timeout = int(options.get("TIMEOUT", "5"))

    module("MONGODB UNAUTHENTICATED CHECK")
    info(f"Target: {host}:{port}")

    # check if bson module available
    try:
        import bson
    except ImportError:
        err("pymongo not installed — install: pip install pymongo")
        info("fallback: manually test with: mongo --host %s --port %s" % (host, port))
        return

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
    except Exception as e:
        err(f"connect failed: {e}")
        return

    # try unauth isMaster
    try:
        req = _op_msg({"isMaster": 1})
        s.sendall(req)
        reply = _read_reply(s, timeout)
        if reply:
            found("MONGODB ACCEPTS UNAUTHENTICATED REQUESTS")
            info(f"reply size: {len(reply)} bytes")
            # try listDatabases
            try:
                req2 = _op_msg({"listDatabases": 1})
                s.sendall(req2)
                reply2 = _read_reply(s, timeout)
                if reply2:
                    found("listDatabases works — enumerate dbs")
                    # crude extraction — try to read DB names from BSON
                    import re
                    names = re.findall(rb"[a-zA-Z][a-zA-Z0-9_-]{2,30}", reply2)
                    candidates = [n.decode("utf-8", "ignore") for n in set(names)]
                    likely = [c for c in candidates if c in ("admin", "local", "config") or "-" in c or "_" in c]
                    if likely:
                        warn(f"databases (likely): {', '.join(likely[:10])}")
            except Exception as e:
                info(f"listDatabases failed: {e}")
            if findings:
                findings.add_vuln({
                    "type": "mongodb_unauth",
                    "url": f"mongodb://{host}:{port}",
                    "detail": "MongoDB accepts unauthenticated isMaster",
                }, severity="CRITICAL")
    except Exception as e:
        info(f"unauth test failed: {e}")

    s.close()
    divider()
    success("mongodb check done")

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/cred_redis_unauth.py — NEW FILE. Redis unauthenticated access check.
import socket
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "cred_redis_unauth",
    "category": "creds",
    "description": "Redis unauthenticated check — INFO, CONFIG, keys",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "RPORT": "6379",
    "TIMEOUT": "5",
    "EXTENDED": "yes",   # yes = try CONFIG GET, KEYS, etc
}
REQUIRED = ["RHOST"]


def _send(sock, cmd, timeout=3):
    try:
        sock.sendall(cmd.encode() + b"\r\n")
        sock.settimeout(timeout)
        data = sock.recv(8192)
        return data.decode("utf-8", "ignore")
    except Exception:
        return ""


def run(options, findings=None):
    host = options["RHOST"].strip()
    port = int(options.get("RPORT", "6379"))
    timeout = int(options.get("TIMEOUT", "5"))
    extended = options.get("EXTENDED", "yes").lower() == "yes"

    module("REDIS UNAUTHENTICATED CHECK")
    info(f"Target: {host}:{port}")

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
    except Exception as e:
        err(f"connect failed: {e}")
        return

    # PING
    resp = _send(s, "PING")
    info(f"PING → {resp.strip()[:80]}")

    if "NOAUTH" in resp:
        info("Redis requires AUTH — not vulnerable to unauth")
        s.close()
        return

    if "PONG" in resp or "+PONG" in resp:
        found("REDIS UNAUTHENTICATED ACCESS")
        if findings:
            findings.add_vuln({
                "type": "redis_unauth",
                "url": f"redis://{host}:{port}",
                "detail": "Redis open without authentication",
            }, severity="CRITICAL")

        if extended:
            divider()
            info("INFO server")
            server_info = _send(s, "INFO server")
            for line in (server_info or "").splitlines()[:20]:
                if line.startswith(("redis_version", "os:", "arch_bits",
                                    "process_id", "run_id", "tcp_port",
                                    "uptime_in_seconds", "config_file")):
                    print(f"  {C.CYAN}{line}{C.RESET}")

            divider()
            info("CONFIG GET dir")
            cfg = _send(s, "CONFIG GET dir")
            for line in (cfg or "").splitlines():
                if "/" in line or ":" in line:
                    print(f"  {C.CYAN}{line}{C.RESET}")
            if cfg and "/" in cfg:
                if findings:
                    findings.add_vuln({
                        "type": "redis_config_readable",
                        "url": f"redis://{host}:{port}",
                        "detail": f"CONFIG GET readable: {cfg[:200]}",
                    }, severity="HIGH")

            divider()
            info("KEYS *")
            keys = _send(s, "KEYS *", timeout=5)
            print(f"  {keys[:300]}")
            if keys and "*" not in keys.splitlines()[0] and "keys" in keys.lower():
                if findings:
                    findings.add_vuln({
                        "type": "redis_keys_readable",
                        "url": f"redis://{host}:{port}",
                        "detail": "KEYS * returned data — data leak",
                    }, severity="HIGH")

    s.close()
    divider()
    success("redis check done")

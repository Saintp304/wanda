# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/net_banner_grab.py — NEW FILE. Enhanced banner grab (non-HTTP protocols).
import socket
import ssl
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "net_banner_grab",
    "category": "recon",
    "description": "Banner grab — SSH, FTP, SMTP, MySQL, RDP, VNC, etc",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "RPORT": None,
    "PORTS": "21,22,23,25,53,80,110,143,443,445,587,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9000,9200,11211,27017",
    "TIMEOUT": "3",
    "USE_TLS": "auto",   # auto | yes | no
}
REQUIRED = ["RHOST"]

PROBES = {
    21: b"",                   # FTP sends banner
    22: b"",                   # SSH sends banner
    23: b"",                   # telnet sends banner
    25: b"EHLO wanda\r\n",
    80: b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    110: b"",                  # POP3 sends banner
    143: b"",                  # IMAP sends banner
    443: b"",                  # HTTPS: needs TLS — handled
    445: b"",                  # SMB — needs SMB protocol
    587: b"EHLO wanda\r\n",
    993: b"",                  # IMAPS — TLS
    995: b"",                  # POP3S — TLS
    1433: b"",                 # MSSQL sends banner
    1521: b"",                 # Oracle listener — sends banner
    3306: b"",                 # MySQL sends banner
    3389: b"",                 # RDP
    5432: b"",                 # PostgreSQL may not send banner
    5900: b"",                 # VNC sends RFB version
    6379: b"PING\r\n",         # Redis
    8080: b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    8443: b"",                 # HTTPS — TLS
    9000: b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
    11211: b"version\r\n",     # Memcached
    27017: b"",                # MongoDB
}

TLS_PORTS = {443, 993, 995, 8443, 9443, 465}


def _grab(host, port, timeout, use_tls):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))

        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)

        probe = PROBES.get(port, b"")
        if probe:
            s.sendall(probe)
        s.settimeout(timeout)
        data = s.recv(2048)
        s.close()
        return data
    except Exception as e:
        return None


def _classify(port, data):
    if not data:
        return None, None
    txt = data.decode("utf-8", "ignore")
    low = txt.lower()
    if "ssh-" in low:
        version = txt.split("ssh-")[1].split()[0] if "ssh-" in txt else "?"
        return "ssh", f"version={version}"
    if "ftp" in low:
        return "ftp", txt.splitlines()[0][:100] if txt.splitlines() else ""
    if "smtp" in low or "esmtp" in low or "220 " in low[:4]:
        return "smtp", txt.splitlines()[0][:100] if txt.splitlines() else ""
    if "pop3" in low or "+ok" in low[:4]:
        return "pop3", txt.splitlines()[0][:100] if txt.splitlines() else ""
    if "imap" in low or "* ok" in low[:4]:
        return "imap", txt.splitlines()[0][:100] if txt.splitlines() else ""
    if "mysql" in low:
        return "mysql", txt[:80]
    if "http/" in low:
        m = None
        for line in txt.splitlines():
            if line.lower().startswith("server:"):
                m = line
                break
        return "http", m or txt.splitlines()[0][:80]
    if "rfb" in low[:5]:
        return "vnc", txt.splitlines()[0][:80]
    if "redis" in low or "+pong" in low:
        return "redis", txt.strip()[:80]
    if "microsoft" in low or "rdp" in low:
        return "rdp", txt[:80]
    if "memcached" in low or "version" in low[:20]:
        return "memcached", txt.splitlines()[0][:80] if txt.splitlines() else txt[:80]
    if "postgres" in low:
        return "postgres", txt[:80]
    return "unknown", txt.splitlines()[0][:80] if txt.splitlines() else txt[:80]


def run(options, findings=None):
    host = options["RHOST"].strip()
    port_opt = options.get("RPORT", "").strip()
    tls_opt = options.get("USE_TLS", "auto").lower()
    timeout = float(options.get("TIMEOUT", "3"))

    if port_opt:
        ports = [int(port_opt)]
    else:
        ports = [int(p.strip()) for p in options["PORTS"].split(",") if p.strip()]

    module("BANNER GRAB")
    info(f"Target: {host}  |  {len(ports)} port(s)")

    results = {}
    for port in ports:
        use_tls = False
        if tls_opt == "yes":
            use_tls = True
        elif tls_opt == "auto":
            use_tls = port in TLS_PORTS

        data = _grab(host, port, timeout, use_tls)
        if not data:
            info(f"  {port}: no banner")
            continue

        service, banner = _classify(port, data)
        results[port] = (service, banner)
        found(f"  {port}: {service}  —  {banner[:100]}")
        if findings:
            findings.add_port(host, port, service=service)
            findings.add_vuln({
                "type": "banner",
                "url": f"{host}:{port}",
                "detail": f"{service}: {banner[:150]}",
            }, severity="INFO")

    divider()
    success(f"banner grab complete — {len(results)}/{len(ports)} responded")
    if results:
        print(f"\n{C.BOLD}Collected banners:{C.RESET}")
        for port, (service, banner) in sorted(results.items()):
            print(f"  {C.CYAN}{port}{C.RESET} {C.DIM}({service}){C.RESET}: {banner[:120]}")

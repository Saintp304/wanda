# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/recon_portscan.py — REPLACE. Port scan with service fingerprint + banner grab.
import socket
import concurrent.futures
import re
import time

from core.colors import emit, C

MODULE_INFO = {
    "name": "recon_portscan",
    "category": "recon",
    "description": "TCP port scan with service/banner fingerprint",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "PORTS": "21,22,23,25,53,80,110,143,443,445,587,993,995,1433,1521,"
             "2049,3306,3389,5432,5900,6379,8080,8443,9000,9200,11211,27017",
    "TOP_PORTS": "no",           # yes = scan top 1000 well-known ports
    "TIMEOUT": "1.0",
    "THREADS": "80",
    "BANNER": "yes",
    "BANNER_TIMEOUT": "2.0",
}
REQUIRED = ["RHOST"]

TOP_1000 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
    3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8010, 8031, 8080,
    8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156,
    49157,
    1434, 1521, 2222, 2375, 2376, 3128, 3260, 4444, 4445, 4505, 4506, 5038, 5555,
    5601, 5672, 5683, 5901, 5984, 6002, 6003, 6443, 6666, 7001, 7002, 7003, 7004,
    7005, 7006, 7007, 7008, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8011, 8012,
    8013, 8014, 8015, 8016, 8017, 8018, 8019, 8020, 8021, 8022, 8023, 8024, 8025,
    8026, 8027, 8028, 8029, 8030, 8032, 8033, 8040, 8041, 8042, 8043, 8044, 8045,
    8046, 8047, 8048, 8049, 8050, 8051, 8052, 8053, 8054, 8055, 8056, 8057, 8058,
    8059, 8060, 8061, 8062, 8063, 8064, 8065, 8066, 8067, 8068, 8069, 8070, 8071,
    8072, 8073, 8074, 8075, 8076, 8077, 8078, 8079, 8082, 8083, 8084, 8085, 8086,
    8087, 8088, 8089, 8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099,
    8181, 8200, 8300, 8500, 8600, 8800, 9001, 9002, 9003, 9004, 9005, 9006, 9007,
    9008, 9009, 9010, 9011, 9020, 9090, 9091, 9200, 9300, 9400, 9500, 9600, 9800,
    9900, 10001, 10002, 10010, 10050, 10250, 10255, 10500, 11000, 11111, 11211,
    12000, 12345, 13722, 13724, 13782, 13783, 16992, 16993, 16994, 16995, 19101,
    20000, 20031, 20221, 20222, 27017, 27018, 28017, 30000, 31337, 32770, 32771,
    32772, 32773, 32774, 32775, 32776, 32777, 32778, 32779, 32780, 32781, 32782,
    32783, 32784, 32785, 40000, 50000, 50001, 50002, 50003, 50050, 55555, 55556,
    55557, 55558, 55559, 55560, 55561, 55562, 55563, 55564, 55565, 55566, 55567,
    55568, 55569, 55570, 55571, 55572, 55573, 55574, 55575, 55576, 55577, 55578,
    55579, 55580, 55581, 55582, 55583, 55584, 55585, 55586, 55587, 55588, 55589,
    55590, 55591, 55592, 55593, 55594, 55595, 55596, 55597, 55598, 55599,
]

# protocol probes — sent after connect, small response captured
PROBES = {
    22:   b"",                                 # SSH sends banner on its own
    21:   b"",                                 # FTP sends banner
    25:   b"EHLO wanda\r\n",
    110:  b"",                                 # POP3 sends banner
    143:  b"",                                 # IMAP sends banner
    587:  b"EHLO wanda\r\n",
    80:   b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    443:  b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    8443: b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\nHost: wanda\r\n\r\n",
    3306: b"",                                 # MySQL sends banner
    5432: b"",                                 # PostgreSQL may or may not
    6379: b"PING\r\n",
    11211: b"version\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
    27017: b"",
}

SERVICE_BY_PORT = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    587: "smtp-submission", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 9000: "http-alt", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}


def _scan_one(host, port, timeout, do_banner, banner_timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
    except Exception:
        s.close()
        return port, False, ""
    banner = ""
    if do_banner:
        try:
            s.settimeout(banner_timeout)
            probe = PROBES.get(port, b"")
            if probe:
                s.sendall(probe)
            data = s.recv(512)
            if data:
                banner = data.decode("utf-8", "ignore").strip().splitlines()[0][:120]
        except Exception:
            pass
    s.close()
    return port, True, banner


def _guess_service(port, banner):
    b = banner.lower()
    if "ssh-" in b: return "ssh", b.split("ssh-")[-1].split("-")[0] if "ssh-" in b else ""
    if "ftp" in b: return "ftp", ""
    if "smtp" in b or "esmtp" in b: return "smtp", ""
    if "pop3" in b: return "pop3", ""
    if "imap" in b: return "imap", ""
    if "mysql" in b: return "mysql", ""
    if "redis" in b: return "redis", ""
    if "memcached" in b: return "memcached", ""
    if "http/" in b:
        m = re.search(r"server:\s*([^\r\n]+)", b, re.I)
        return "http", m.group(1).strip() if m else ""
    if "microsoft-iis" in b: return "http/iis", ""
    if "nginx" in b: return "http/nginx", ""
    return SERVICE_BY_PORT.get(port, "unknown"), ""


def run(options, findings=None):
    host = options["RHOST"].strip()
    threads = max(1, min(200, int(options.get("THREADS", "80"))))
    timeout = float(options.get("TIMEOUT", "1.0"))
    do_banner = options.get("BANNER", "yes").lower() == "yes"
    banner_timeout = float(options.get("BANNER_TIMEOUT", "2.0"))

    if options.get("TOP_PORTS", "no").lower() == "yes":
        ports = sorted(set(TOP_1000))
    else:
        ports = sorted({int(p.strip()) for p in options["PORTS"].split(",") if p.strip()})

    emit(f"[*] scanning {host} — {len(ports)} ports, {threads} threads, timeout {timeout}s")
    if do_banner:
        emit(f"[*] banner grab enabled (timeout {banner_timeout}s)")

    open_ports = []
    service_map = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_scan_one, host, p, timeout, do_banner, banner_timeout): p
                   for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            port, ok, banner = fut.result()
            if not ok:
                continue
            open_ports.append(port)
            service, version = _guess_service(port, banner)
            service_map[port] = (service, version, banner)
            ver = f" {version}" if version else ""
            bn = f"  [{banner[:60]}]" if banner else ""
            emit(f"[+] {host}:{port} open  ({service}{ver}){bn}")

    if findings:
        findings.add_host(host)
        for p in open_ports:
            svc, ver, _ = service_map[p]
            findings.add_port(host, p, service=svc)

    emit(f"[*] done — {len(open_ports)} open: {sorted(open_ports)}")
    # quick follow-ups
    if open_ports:
        http_ports = [p for p in open_ports if p in (80, 8080, 8000, 8888)]
        https_ports = [p for p in open_ports if p in (443, 8443)]
        if http_ports or https_ports:
            emit(f"[*] next: quick recon_headers http://{host}:{http_ports[0]}" if http_ports
                 else f"[*] next: quick recon_headers https://{host}:{https_ports[0]}")
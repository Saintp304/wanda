# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/net_udp_scan.py — NEW FILE. UDP port scan (common services).
import socket
import struct
import concurrent.futures
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "net_udp_scan",
    "category": "recon",
    "description": "UDP scan — DNS, SNMP, NTP, TFTP, etc (basic probe)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "PORTS": "53,67,68,69,111,123,137,138,139,161,162,389,500,514,520,1900,4500,5353",
    "TIMEOUT": "2.0",
    "THREADS": "20",
}
REQUIRED = ["RHOST"]

# common UDP probes
PROBES = {
    53: b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00",  # DNS query (incomplete)
    123: b"\x1b" + b"\x00" * 47,   # NTP mode 3 (client)
    161: b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",  # SNMP v1 get
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",  # SSDP
    5353: b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04_wanda\x04_tcp\x05local\x00\x00\x0c\x00\x01",  # mDNS
}


def _probe(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        probe = PROBES.get(port, b"\x00\x00\x00\x00")
        s.sendto(probe, (ip, port))
        try:
            data, addr = s.recvfrom(4096)
            if data:
                return port, True, len(data)
        except socket.timeout:
            # no response — could be open filtered or open
            # try ICMP? not in stdlib
            pass
        except ConnectionRefusedError:
            return port, False, 0  # ICMP port unreachable
        except Exception:
            pass
        return port, False, 0
    except Exception:
        return port, False, 0
    finally:
        try:
            s.close()
        except Exception:
            pass


def run(options, findings=None):
    host = options["RHOST"].strip()
    ports = [int(p.strip()) for p in options["PORTS"].split(",") if p.strip()]
    timeout = float(options.get("TIMEOUT", "2.0"))
    threads = max(1, min(50, int(options.get("THREADS", "20"))))

    module("UDP PORT SCAN")
    try:
        ip = socket.gethostbyname(host)
        info(f"Target: {host} → {ip}")
    except Exception as e:
        err(f"cannot resolve: {e}")
        return
    info(f"ports: {len(ports)}  |  timeout: {timeout}s")

    divider()
    open_udp = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(_probe, ip, p, timeout) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            port, responded, size = fut.result()
            if responded:
                open_udp.append(port)
                found(f"{host}:{port}/udp responded ({size}B)")

    divider()
    if open_udp:
        success(f"UDP scan complete — {len(open_udp)} port(s) responded: {sorted(open_udp)}")
        if findings:
            for p in open_udp:
                findings.add_port(host, p, service="udp")
    else:
        info("UDP scan complete — no responses (targets may filter or ports closed)")
    info("note: UDP detection is unreliable without raw sockets/ICMP — negative results mean 'no response' not 'definitely closed'")

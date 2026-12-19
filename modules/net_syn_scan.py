# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/net_syn_scan.py — NEW FILE. SYN scan (raw socket) with TCP-connect fallback.
import socket
import os
import struct
import random
import time
import concurrent.futures
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "net_syn_scan",
    "category": "recon",
    "description": "SYN port scan — raw socket (needs root) or TCP-connect fallback",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "PORTS": "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,9200,27017",
    "TIMEOUT": "1.5",
    "THREADS": "80",
    "MODE": "auto",   # auto | syn | connect
}
REQUIRED = ["RHOST"]


def _can_raw():
    """Check if we can create a raw socket (needs root)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        return True
    except PermissionError:
        return False
    except Exception:
        return False


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _syn_probe(dst_ip, dst_port, timeout):
    """Send SYN via raw socket, wait for SYN-ACK or RST."""
    try:
        src_port = random.randint(1024, 65535)
        seq = random.randint(1, 2**32 - 1)
        # IP header
        ip_ihl = 5
        ip_ver = 4
        ip_tos = 0
        ip_tot_len = 0
        ip_id = random.randint(1, 65535)
        ip_frag_off = 0
        ip_ttl = 64
        ip_proto = socket.IPPROTO_TCP
        ip_check = 0
        ip_saddr = socket.inet_aton(socket.gethostbyname(socket.gethostname()))
        ip_daddr = socket.inet_aton(dst_ip)
        ip_ihl_ver = (ip_ver << 4) + ip_ihl
        ip_header = struct.pack("!BBHHHBBH4s4s",
                                 ip_ihl_ver, ip_tos, ip_tot_len, ip_id,
                                 ip_frag_off, ip_ttl, ip_proto, ip_check,
                                 ip_saddr, ip_daddr)
        # TCP header — SYN
        tcp_offset_res = (5 << 4) + 0
        tcp_flags = 0x02  # SYN
        tcp_window = socket.htons(5840)
        tcp_check = 0
        tcp_urg_ptr = 0
        tcp_header = struct.pack("!HHLLBBHHH",
                                  src_port, dst_port, seq, 0,
                                  tcp_offset_res, tcp_flags, tcp_window,
                                  tcp_check, tcp_urg_ptr)
        # pseudo header for checksum
        psh = struct.pack("!4s4sBBH", ip_saddr, ip_daddr, 0, ip_proto,
                          len(tcp_header))
        tcp_check = _checksum(psh + tcp_header)
        tcp_header = struct.pack("!HHLLBBHHH",
                                  src_port, dst_port, seq, 0,
                                  tcp_offset_res, tcp_flags, tcp_window,
                                  tcp_check, tcp_urg_ptr)
        packet = ip_header + tcp_header

        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.settimeout(timeout)
        s.sendto(packet, (dst_ip, 0))
        start = time.time()
        while time.time() - start < timeout:
            try:
                data, addr = s.recvfrom(65535)
                if addr[0] != dst_ip:
                    continue
                # parse TCP header in reply
                ihl = (data[0] & 0x0F) * 4
                tcp = data[ihl:]
                if len(tcp) < 14:
                    continue
                sport, dport, seq, ack = struct.unpack("!HHLL", tcp[:14])
                if sport == dst_port and dport == src_port:
                    flags = tcp[13]
                    if flags & 0x12:  # SYN-ACK
                        s.close()
                        return True  # open
                    if flags & 0x04:  # RST
                        s.close()
                        return False  # closed
            except socket.timeout:
                break
        s.close()
    except Exception:
        pass
    return False


def _connect_probe(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def run(options, findings=None):
    host = options["RHOST"].strip()
    ports = [int(p.strip()) for p in options["PORTS"].split(",") if p.strip()]
    timeout = float(options.get("TIMEOUT", "1.5"))
    threads = max(1, min(200, int(options.get("THREADS", "80"))))
    mode_opt = options.get("MODE", "auto").lower()

    module("PORT SCAN (SYN / CONNECT)")
    try:
        ip = socket.gethostbyname(host)
        info(f"Target: {host} → {ip}")
    except Exception as e:
        err(f"cannot resolve: {e}")
        return

    if mode_opt == "auto":
        if _can_raw():
            mode = "syn"
            found("root available — using SYN scan")
        else:
            mode = "connect"
            info("no raw socket capability — falling back to TCP-connect scan")
            info("(run as root: termux-chroot, or su for SYN scan)")
    else:
        mode = mode_opt
        if mode == "syn" and not _can_raw():
            err("SYN scan needs root — falling back to connect")
            mode = "connect"

    info(f"mode: {mode}  |  ports: {len(ports)}  |  threads: {threads}")

    if mode == "syn":
        def scan_one(p):
            return p, _syn_probe(ip, p, timeout)
    else:
        def scan_one(p):
            return p, _connect_probe(ip, p, timeout)

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for port, ok in ex.map(scan_one, ports):
            if ok:
                open_ports.append(port)
                found(f"{host}:{port} open")

    if findings:
        findings.add_host(host)
        for p in open_ports:
            findings.add_port(host, p)

    divider()
    success(f"scan complete — {len(open_ports)} open: {sorted(open_ports)}")

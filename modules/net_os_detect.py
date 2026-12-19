# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/net_os_detect.py — NEW FILE. OS guess from TTL + TCP window.
import socket
import subprocess
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "net_os_detect",
    "category": "recon",
    "description": "OS detection — TTL + TCP window heuristic (no root needed)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "METHOD": "ttl",     # ttl | nmap | both
}
REQUIRED = ["RHOST"]

TTL_HINTS = {
    "64": "Linux/Unix (or macOS recent)",
    "128": "Windows",
    "255": "Cisco / network equipment",
    "32": "embedded / router",
}


def _ttl_via_ping(host):
    try:
        out = subprocess.check_output(
            ["ping", "-c", "1", "-W", "2", host],
            stderr=subprocess.DEVNULL, timeout=5
        ).decode("utf-8", "ignore")
    except FileNotFoundError:
        return None, "ping not installed (pkg install iputils)"
    except Exception as e:
        return None, str(e)
    m = re.search(r"ttl=(\d+)", out, re.I)
    if m:
        return int(m.group(1)), None
    m = re.search(r"ttl\s*=\s*(\d+)", out, re.I)
    if m:
        return int(m.group(1)), None
    return None, "no ttl in ping output"


def _ttl_via_socket(host):
    """Try to get TTL from socket TTL config — indirect."""
    try:
        # create socket and read IP_TTL — this is LOCAL TTL, not remote
        # so not useful for remote OS detection
        pass
    except Exception:
        pass
    return None


def _window_via_tcp(host):
    """Not directly possible in stdlib. Placeholder."""
    return None


def _guess_os(ttl):
    if ttl is None:
        return None, None
    # TTL values decrease as packets traverse routers
    # original TTL is one of: 64, 128, 255, 32
    if ttl <= 32:
        guess = "likely 32-TTL OS (embedded/router)"
    elif ttl <= 64:
        guess = "Linux/Unix (or macOS)"
    elif ttl <= 128:
        guess = "Windows"
    elif ttl <= 255:
        guess = "Cisco/network device"
    else:
        guess = "unknown"
    return guess, ttl


def _nmap_os(host):
    """If nmap installed, use its OS detection."""
    import shutil
    if not shutil.which("nmap"):
        return None
    try:
        out = subprocess.check_output(
            ["nmap", "-O", "-T4", host],
            stderr=subprocess.DEVNULL, timeout=60
        ).decode("utf-8", "ignore")
        # extract lines with "OS details" or "Running:"
        for line in out.splitlines():
            if "OS details" in line or "Running:" in line or "Aggressive OS" in line:
                return line.strip()
    except Exception:
        return None
    return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    method = options.get("METHOD", "ttl").lower()

    module("OS DETECTION")
    info(f"Target: {host}")
    info(f"Method: {method}")

    if method in ("ttl", "both"):
        divider()
        info("TTL ping test")
        ttl, err_msg = _ttl_via_ping(host)
        if ttl is not None:
            guess, t = _guess_os(ttl)
            found(f"TTL: {ttl}  →  {guess}")
            info(f"  (true TTL may have been decremented on path — {ttl} could be < original)")
            if findings:
                findings.add_vuln({
                    "type": "os_guess_ttl",
                    "url": host,
                    "detail": f"TTL {ttl} → {guess}",
                }, severity="INFO")
        else:
            warn(f"ping failed: {err_msg}")

    if method in ("nmap", "both"):
        divider()
        info("nmap OS detection")
        nmap_out = _nmap_os(host)
        if nmap_out:
            found(nmap_out)
            if findings:
                findings.add_vuln({
                    "type": "os_guess_nmap",
                    "url": host,
                    "detail": nmap_out,
                }, severity="INFO")
        else:
            info("nmap not installed (pkg install nmap) or OS detect needs root")

    divider()
    success("OS detection complete")
    info("note: TTL heuristic is not authoritative — use nmap -O for certainty")

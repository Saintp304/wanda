# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_ws_probe.py — NEW FILE. WebSocket testing.
import socket
import ssl
import base64
import os
import struct
import hashlib
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_ws_probe",
    "category": "web",
    "description": "WebSocket probe — upgrade, auth, message testing",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,       # ws:// or wss:// URL
    "ORIGIN": "",         # Origin header (empty = none)
    "PAYLOAD": "hello",
    "TIMEOUT": "5",
    "SEND_PAYLOADS": "yes",
}
REQUIRED = ["TARGET"]


def _ws_handshake(host, port, path, use_tls, origin, timeout):
    """Perform WebSocket handshake, return (ok, sock, response) or (False, None, error)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
    except Exception as e:
        return False, None, str(e)

    if use_tls:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        except Exception as e:
            s.close()
            return False, None, f"tls: {e}"

    key = base64.b64encode(os.urandom(16)).decode()
    headers = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if origin:
        headers.append(f"Origin: {origin}")
    headers.append("")
    headers.append("")
    req = "\r\n".join(headers).encode()

    try:
        s.sendall(req)
        s.settimeout(timeout)
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(1024)
            if not chunk:
                break
            resp += chunk
    except Exception as e:
        s.close()
        return False, None, str(e)

    txt = resp.decode("utf-8", "ignore")
    if "101" in txt.splitlines()[0] if txt.splitlines() else False:
        return True, s, txt
    s.close()
    return False, None, txt[:200]


def _send_ws_frame(sock, payload):
    """Send a text frame (client -> server, masked)."""
    data = payload.encode() if isinstance(payload, str) else payload
    mask = os.urandom(4)
    header = bytearray()
    header.append(0x81)  # FIN + text
    if len(data) < 126:
        header.append(0x80 | len(data))
    elif len(data) < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", len(data)))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", len(data)))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(bytes(header) + masked)


def _recv_ws_frame(sock, timeout=3):
    sock.settimeout(timeout)
    try:
        hdr = sock.recv(2)
        if len(hdr) < 2:
            return None
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack(">H", sock.recv(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", sock.recv(8))[0]
        data = b""
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                break
            data += chunk
        return {"opcode": opcode, "data": data}
    except socket.timeout:
        return None
    except Exception:
        return None


def run(options, findings=None):
    target = options["TARGET"].strip()
    origin = options.get("ORIGIN", "").strip()
    payload = options.get("PAYLOAD", "hello")
    timeout = float(options.get("TIMEOUT", "5"))
    send_payloads = options.get("SEND_PAYLOADS", "yes").lower() == "yes"

    module("WEBSOCKET PROBE")
    info(f"Target: {target}")

    # parse ws:// or wss://
    import urllib.parse
    if target.startswith("ws://"):
        use_tls = False
        rest = target[5:]
    elif target.startswith("wss://"):
        use_tls = True
        rest = target[6:]
    elif target.startswith("http://") or target.startswith("https://"):
        use_tls = target.startswith("https")
        rest = target.split("://", 1)[1]
        info("no ws:// prefix — treating http(s) as ws(s)")
    else:
        warn("unknown scheme — defaulting to ws://")
        use_tls = False
        rest = target

    if "/" in rest:
        host_port, path = rest.split("/", 1)
        path = "/" + path
    else:
        host_port = rest
        path = "/"

    if ":" in host_port:
        host, port_s = host_port.rsplit(":", 1)
        port = int(port_s)
    else:
        host = host_port
        port = 443 if use_tls else 80

    info(f"connect: {host}:{port}{path}  (tls={use_tls})")

    ok, sock, resp = _ws_handshake(host, port, path, use_tls, origin, timeout)
    if not ok:
        err(f"handshake failed: {resp}")
        return

    found("WEBSOCKET UPGRADE ACCEPTED (101)")
    info(f"handshake headers:\n{resp[:400]}")

    if findings:
        findings.add_vuln({
            "type": "websocket_open",
            "url": target,
            "detail": f"WS connection accepted at {host}:{port}{path}",
        }, severity="INFO")

    if not send_payloads:
        try:
            sock.close()
        except Exception:
            pass
        divider()
        success("WS probe complete — connection confirmed")
        return

    divider()
    info("sending test payloads...")

    test_payloads = [
        payload,
        '{"type":"ping"}',
        '{"action":"echo","data":"wanda_test"}',
        "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
        "'; DROP TABLE users;--",
        "<script>alert(1)</script>",
    ]

    for pl in test_payloads:
        try:
            _send_ws_frame(sock, pl)
            info(f"  → sent: {pl[:60]}")
            reply = _recv_ws_frame(sock, timeout=2)
            if reply:
                data = reply["data"].decode("utf-8", "ignore")
                found(f"  ← recv (opcode {reply['opcode']}): {data[:200]}")
                # check if server echoed payload back (possible reflection)
                if pl[:20] in data:
                    warn(f"  reflection detected — server echoes client input")
                    if findings:
                        findings.add_vuln({
                            "type": "ws_reflection",
                            "url": target,
                            "detail": f"server echoed payload: {data[:100]}",
                        }, severity="LOW")
                # check for script injection
                if "<script" in data or "alert(1)" in data:
                    warn(f"  possible XSS via WS")
                    if findings:
                        findings.add_vuln({
                            "type": "ws_xss",
                            "url": target,
                            "detail": f"script echoed: {data[:100]}",
                        }, severity="HIGH")
            else:
                info("  ← no reply")
        except Exception as e:
            warn(f"  send error: {e}")
            break
        time.sleep(0.3)

    try:
        sock.close()
    except Exception:
        pass

    divider()
    success("WebSocket probe complete")
    info("note: WS is a protocol-level check — verify manually in browser DevTools")

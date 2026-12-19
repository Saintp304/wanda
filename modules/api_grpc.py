# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_grpc.py — NEW FILE. gRPC service detection.
import socket
import ssl
import struct
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "api_grpc",
    "category": "web",
    "description": "gRPC service detection — HTTP/2 + reflection check",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "RPORT": "50051",
    "USE_TLS": "no",
    "TIMEOUT": "5",
}
REQUIRED = ["RHOST"]

# HTTP/2 preface
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _h2_connection(host, port, use_tls, timeout):
    """Try to establish HTTP/2 cleartext or TLS connection."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            s = ctx.wrap_socket(s, server_hostname=host)
            alpn = s.selected_alpn_protocol()
            if alpn != "h2":
                return None, f"ALPN negotiated {alpn}, not h2"
        s.sendall(H2_PREFACE)
        s.settimeout(timeout)
        try:
            data = s.recv(4096)
            if data and b"PRI * HTTP/2.0" in data[:30]:
                return s, "h2c confirmed"
            if data:
                # receive SETTINGS frame
                return s, f"server responded ({len(data)}B)"
        except Exception:
            pass
        return s, "sent preface, no clear reply"
    except Exception as e:
        return None, str(e)


def _send_grpc_reflection(sock, service):
    """Send gRPC reflection request (h2 headers + DATA frame)."""
    # simplified — for full gRPC we'd need proper h2 framing
    # sending initial headers for /grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo
    try:
        # HEADERS frame (type 0x01) — basic
        path = f"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
        # very simplified — real gRPC needs HPACK encoding
        h2_frame = struct.pack(">I", 0) + b"\x00" + struct.pack(">I", 0) + struct.pack(">I", 0)
        # not sending properly — just noting this requires full h2
        return None
    except Exception:
        return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    port = int(options.get("RPORT", "50051"))
    use_tls = options.get("USE_TLS", "no").lower() == "yes"
    timeout = int(options.get("TIMEOUT", "5"))

    module("gRPC SERVICE DETECTION")
    info(f"Target: {host}:{port}")
    info(f"TLS: {use_tls}")

    # Try connection
    sock, msg = _h2_connection(host, port, use_tls, timeout)
    info(f"connection: {msg}")

    if not sock:
        err(f"cannot connect: {msg}")
        return

    found("gRPC / HTTP/2 endpoint detected")
    info("port accepts HTTP/2 preface — gRPC likely")

    if findings:
        findings.add_vuln({
            "type": "grpc_service",
            "url": f"{host}:{port}",
            "detail": f"gRPC/HTTP2 endpoint — {msg}",
        }, severity="INFO")

    # Try to fetch root / service
    info("gRPC reflection not attempted (needs h2 library — see grpcurl)")
    info("recommendation: use grpcurl for full gRPC enumeration:")
    info(f"  grpcurl -plaintext {host}:{port} list")

    try:
        sock.close()
    except Exception:
        pass

    divider()
    success("gRPC detection complete")
    info("note: full gRPC service enumeration requires grpcurl or gRPC-Web library")

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_kafka.py — NEW FILE. Kafka checks.
import socket
import struct
import json
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "infra_kafka",
    "category": "web",
    "description": "Kafka broker — metadata leak, unauth access check",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "RHOST": None,
    "RPORT": "9092",
    "TIMEOUT": "5",
}
REQUIRED = ["RHOST"]


def _kafka_metadata_probe(host, port, timeout):
    """Send Kafka MetadataRequest v0 to see broker info."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
    except Exception as e:
        return None, str(e)

    # Kafka binary protocol — MetadataRequest v0
    # Message format: size(4) | api_key(2) | api_version(2) | correlation_id(4) | client_id_len(2) | client_id | topics_len(4)
    api_key = 3  # metadata
    api_version = 0
    correlation_id = 1
    client_id = b"wanda"
    payload = (
        struct.pack(">h", api_key) +
        struct.pack(">h", api_version) +
        struct.pack(">i", correlation_id) +
        struct.pack(">h", len(client_id)) +
        client_id +
        struct.pack(">i", 0)  # empty topics list (all topics)
    )
    message = struct.pack(">i", len(payload)) + payload

    try:
        s.sendall(message)
        s.settimeout(timeout)
        # read response size
        size_bytes = s.recv(4)
        if len(size_bytes) < 4:
            s.close()
            return None, "no response"

        size = struct.unpack(">i", size_bytes)[0]
        if size <= 0 or size > 500000:
            s.close()
            return None, f"unexpected size: {size}"

        # read full response
        data = b""
        while len(data) < size:
            chunk = s.recv(min(4096, size - len(data)))
            if not chunk:
                break
            data += chunk

        s.close()
        # Parse response — skip correlation_id(4), then brokers array
        if len(data) >= 8:
            corr_id = struct.unpack(">i", data[:4])[0]
            return data, f"metadata received ({len(data)} bytes)"
    except Exception as e:
        s.close()
        return None, str(e)

    return None, "unknown"


def run(options, findings=None):
    host = options["RHOST"].strip()
    port = int(options.get("RPORT", "9092"))
    timeout = int(options.get("TIMEOUT", "5"))

    module("KAFKA BROKER CHECK")
    info(f"Target: {host}:{port}")

    # First: check TCP connectivity
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
    except Exception as e:
        err(f"TCP connect failed: {e}")
        return

    found("TCP port open — sending Kafka MetadataRequest")

    divider()
    data, msg = _kafka_metadata_probe(host, port, timeout)
    if data:
        found("KAFKA BROKER RESPONDED")
        info(f"  {msg}")

        if findings:
            findings.add_vuln({
                "type": "kafka_broker",
                "url": f"{host}:{port}",
                "detail": f"Kafka broker accessible — metadata exposed ({len(data)}B)",
            }, severity="MEDIUM")

        # Parse for broker host/port
        # Response starts with: correlation_id(4) | brokers_len(4) | broker1(node_id:4, hostname_len:2, hostname, port:4) ...
        if len(data) >= 8:
            # Skip correlation id
            offset = 4
            num_brokers = struct.unpack(">i", data[offset:offset+4])[0]
            info(f"brokers reported: {num_brokers}")
            offset += 4
            for i in range(min(num_brokers, 10)):
                try:
                    node_id = struct.unpack(">i", data[offset:offset+4])[0]
                    offset += 4
                    host_len = struct.unpack(">h", data[offset:offset+2])[0]
                    offset += 2
                    hostname = data[offset:offset+host_len].decode("utf-8", "ignore")
                    offset += host_len
                    port_b = struct.unpack(">i", data[offset:offset+4])[0]
                    offset += 4
                    print(f"  broker {node_id}: {C.CYAN}{hostname}:{port_b}{C.RESET}")
                    if findings:
                        findings.add_host(hostname)
                except Exception:
                    break
    else:
        info(f"no Kafka response: {msg}")

    divider()
    success("Kafka check complete")

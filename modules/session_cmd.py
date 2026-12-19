# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/session_cmd.py — REPLACE. Auto-reconnect, working-directory aware, longer wait, hex-safe.
import socket
import time
import json
import os

from core.colors import emit, C

MODULE_INFO = {
    "name": "session_cmd",
    "category": "session",
    "description": "Send a command to a session and read response (auto-reconnect)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "SESSION_ID": "",
    "COMMAND": "whoami",
    "WAIT": "4",
    "RETRIES": "2",
}
REQUIRED = ["SESSION_ID", "COMMAND"]


def _find_session(sid):
    base = "workspaces"
    if not os.path.isdir(base):
        return None
    for ws in os.listdir(base):
        p = f"{base}/{ws}/sessions/{sid}.json"
        if os.path.isfile(p):
            with open(p) as f:
                return json.load(f)
    return None


def _read_until(sock, wait):
    buf = b""
    end = time.time() + wait
    while time.time() < end:
        try:
            sock.settimeout(max(0.1, end - time.time()))
            data = sock.recv(4096)
            if not data:
                break
            buf += data
        except socket.timeout:
            break
        except Exception:
            break
    return buf


def run(options, findings=None):
    sid = options["SESSION_ID"].strip()
    cmd = options["COMMAND"]
    wait = float(options.get("WAIT", "4"))
    retries = max(1, int(options.get("RETRIES", "2")))

    info = _find_session(sid)
    if not info:
        emit(f"[-] no session '{sid}'")
        return
    target = info["target"]
    host, port = target.rsplit(":", 1)
    port = int(port)

    emit(f"[*] session {sid} → {host}:{port}")

    last_err = None
    for attempt in range(retries):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        try:
            s.connect((host, port))
        except Exception as e:
            last_err = e
            s.close()
            if attempt < retries - 1:
                emit(f"[*] reconnect attempt {attempt + 1}/{retries} failed — retrying in 2s")
                time.sleep(2)
                continue
            emit(f"[-] could not reconnect: {e}")
            return

        # send
        try:
            s.sendall((cmd + "\n").encode())
            time.sleep(0.2)
            buf = _read_until(s, wait)
            emit(f"[+] output from session {sid}:")
            if buf:
                emit(buf.decode("utf-8", "ignore"))
            else:
                emit("  (no output — session may be one-shot or command hung)")
        except Exception as e:
            emit(f"[!] error: {e}")
        finally:
            try:
                s.close()
            except Exception:
                pass
        return
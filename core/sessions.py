# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

from core.colors import emit
import json
import os
from datetime import datetime


class Sessions:
    def __init__(self, workspace="default"):
        self.dir = f"workspaces/{workspace}/sessions"
        os.makedirs(self.dir, exist_ok=True)
        self.sessions = {}
        self._load()

    def _load(self):
        for f in os.listdir(self.dir):
            if f.endswith(".json"):
                with open(os.path.join(self.dir, f)) as fh:
                    d = json.load(fh)
                    self.sessions[d["id"]] = d

    def register(self, sid, kind, target, extra=None):
        self.sessions[sid] = {
            "id": sid,
            "kind": kind,
            "target": target,
            "opened": datetime.now().isoformat(timespec="seconds"),
            "extra": extra or {},
        }
        with open(os.path.join(self.dir, f"{sid}.json"), "w") as f:
            json.dump(self.sessions[sid], f, indent=2)

    def list(self):
        if not self.sessions:
            emit("[-] no sessions")
            return
        emit(f"{'ID':<10} {'KIND':<12} {'TARGET':<24} {'OPENED'}")
        emit("-" * 64)
        for s in self.sessions.values():
            emit(f"{s['id']:<10} {s['kind']:<12} {s['target']:<24} {s['opened']}")

    def kill(self, sid):
        if sid in self.sessions:
            del self.sessions[sid]
            try:
                os.remove(os.path.join(self.dir, f"{sid}.json"))
            except OSError:
                pass
            emit(f"[*] killed {sid}")
        else:
            emit(f"[-] no session {sid}")

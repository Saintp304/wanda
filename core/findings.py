# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# core/findings.py — REPLACE (adds expand_targets + query helpers)
import json
import os
import hashlib
import time

SCHEMA_VERSION = 2

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class Findings:
    def __init__(self, workspace="default"):
        self.workspace = workspace
        self.path = f"workspaces/{workspace}/findings.json"
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.data = self._load()
        self._dirty = False

    def _blank(self):
        return {
            "schema": SCHEMA_VERSION,
            "workspace": self.workspace,
            "created": time.time(),
            "hosts": [],
            "open_ports": {},
            "urls": [],
            "discovered_paths": {},
            "technologies": {},
            "exposed_files": [],
            "credentials_found": [],
            "vulnerabilities": [],
            "secrets": [],
            "sessions_seen": [],
            "notes": [],
            "signatures": [],
        }

    def _load(self):
        if os.path.isfile(self.path):
            try:
                with open(self.path) as f:
                    d = json.load(f)
                base = self._blank()
                for k, v in base.items():
                    d.setdefault(k, v)
                d["schema"] = SCHEMA_VERSION
                return d
            except Exception:
                pass
        return self._blank()

    def save(self):
        if not self._dirty:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=2, default=str)
        os.replace(tmp, self.path)
        self._dirty = False

    def _sig(self, *parts):
        h = hashlib.sha256()
        for p in parts:
            h.update(str(p).encode("utf-8", "ignore"))
            h.update(b"|")
        return h.hexdigest()[:16]

    def _seen(self, sig):
        if sig in self.data["signatures"]:
            return True
        self.data["signatures"].append(sig)
        self._dirty = True
        return False

    def _now(self):
        return time.time()

    # ---------- writes ----------
    def add_host(self, host, meta=None):
        host = str(host).strip().lower()
        if not host or host in self.data["hosts"]:
            return
        self.data["hosts"].append(host)
        if meta:
            self.data.setdefault("host_meta", {})[host] = meta
        self._dirty = True
        self.save()

    def add_port(self, host, port, service=None):
        host = str(host).strip().lower()
        port = int(port)
        entry = self.data["open_ports"].setdefault(host, [])
        if port in entry:
            return
        entry.append(port)
        entry.sort()
        if service:
            self.data.setdefault("port_services", {})[f"{host}:{port}"] = service
        self._dirty = True
        self.save()

    def add_url(self, url):
        if url in self.data["urls"]:
            return
        self.data["urls"].append(url)
        self._dirty = True
        self.save()

    def add_path(self, base_url, path):
        entry = self.data["discovered_paths"].setdefault(base_url, [])
        if path in entry:
            return
        entry.append(path)
        self._dirty = True
        self.save()

    def add_tech(self, url, tech, version=None, confidence=0.5):
        entry = self.data["technologies"].setdefault(url, [])
        item = {"name": tech, "confidence": confidence}
        if version:
            item["version"] = version
        if item in entry:
            return
        entry.append(item)
        self._dirty = True
        self.save()

    def add_exposed(self, item):
        if not isinstance(item, dict):
            return
        sig = self._sig("exposed", item.get("url", ""), item.get("path", ""))
        if self._seen(sig):
            return
        item.setdefault("found_at", self._now())
        self.data["exposed_files"].append(item)
        self._dirty = True
        self.save()

    def add_cred(self, username, password, host, service=None):
        entry = {"username": username, "password": password, "host": host,
                 "service": service or "unknown", "found_at": self._now()}
        sig = self._sig("cred", host, username, password)
        if self._seen(sig):
            return
        self.data["credentials_found"].append(entry)
        self._dirty = True
        self.save()

    def add_secret(self, kind, value, context_url=None, severity="HIGH"):
        sig = self._sig("secret", kind, value[:64])
        if self._seen(sig):
            return
        self.data["secrets"].append({
            "kind": kind, "value": value, "context_url": context_url,
            "severity": severity, "found_at": self._now(),
        })
        self._dirty = True
        self.save()

    def add_vuln(self, item, severity=None, confidence=0.5):
        if not isinstance(item, dict):
            return
        sev = (severity or item.get("severity") or "INFO").upper()
        if sev not in SEVERITY_ORDER:
            sev = "INFO"
        sig = self._sig("vuln", sev, item.get("type", ""),
                        item.get("url", ""), item.get("param", ""))
        if self._seen(sig):
            return
        item["severity"] = sev
        item.setdefault("confidence", confidence)
        item.setdefault("found_at", self._now())
        self.data["vulnerabilities"].append(item)
        self._dirty = True
        self.save()

    def add_note(self, text):
        self.data["notes"].append({"text": text, "at": self._now()})
        self._dirty = True
        self.save()

    # ---------- reads ----------
    def all(self):
        return self.data

    def expand_targets(self, given, mode="urls"):
        """Expand a target using what we already found. See core/targets.py."""
        from core.targets import expand_targets as _expand
        return _expand(given, self, mode=mode)

    def query(self, host=None, type=None, severity=None, tech=None):
        """Pull findings that match. All filters are AND-combined."""
        out = {"hosts": [], "ports": [], "urls": [], "vulns": [], "creds": [], "secrets": []}

        if host:
            host = host.strip().lower()
            out["hosts"] = [h for h in self.data["hosts"] if h == host or h.endswith("." + host)]
            for h, ports in self.data["open_ports"].items():
                if h == host or h.endswith("." + host):
                    for p in ports:
                        out["ports"].append({"host": h, "port": p})
            out["urls"] = [u for u in self.data["urls"] if host in u.lower()]
            out["vulns"] = [v for v in self.data["vulnerabilities"]
                            if host in str(v.get("url", "")).lower()]
            out["creds"] = [c for c in self.data["credentials_found"]
                            if host in str(c.get("host", "")).lower()]
            out["secrets"] = [s for s in self.data["secrets"]
                              if host in str(s.get("context_url", "")).lower()]

        if severity:
            sev = severity.upper()
            out["vulns"] = [v for v in out["vulns"] if v.get("severity") == sev] if out["vulns"] \
                else [v for v in self.data["vulnerabilities"] if v.get("severity") == sev]

        if type:
            t = type.lower()
            if out["vulns"]:
                out["vulns"] = [v for v in out["vulns"] if t in str(v.get("type", "")).lower()]
            else:
                out["vulns"] = [v for v in self.data["vulnerabilities"]
                                if t in str(v.get("type", "")).lower()]

        if tech:
            tl = tech.lower()
            hosts_with_tech = []
            for url, techs in self.data["technologies"].items():
                for t in techs:
                    if tl in str(t.get("name", "")).lower():
                        hosts_with_tech.append(url)
                        break
            out["urls"] = list(set(out["urls"]) | set(hosts_with_tech))

        return out

    def by_severity(self):
        buckets = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        for v in self.data["vulnerabilities"]:
            buckets.setdefault(v.get("severity", "INFO"), []).append(v)
        for c in self.data["credentials_found"]:
            buckets["HIGH"].append({
                "type": "valid_credentials",
                "detail": f"{c['username']}:{c['password']} @ {c['host']}",
                "severity": "HIGH", "found_at": c.get("found_at", 0),
            })
        for s in self.data["secrets"]:
            buckets.setdefault(s.get("severity", "HIGH"), []).append({
                "type": f"secret_{s['kind']}",
                "detail": s["value"][:80],
                "url": s.get("context_url", ""),
                "severity": s.get("severity", "HIGH"),
                "found_at": s.get("found_at", 0),
            })
        return buckets

    def summary(self):
        b = self.by_severity()
        return {
            "hosts": len(self.data["hosts"]),
            "ports": sum(len(v) for v in self.data["open_ports"].values()),
            "urls": len(self.data["urls"]),
            "paths": sum(len(v) for v in self.data["discovered_paths"].values()),
            "creds": len(self.data["credentials_found"]),
            "secrets": len(self.data["secrets"]),
            "CRITICAL": len(b["CRITICAL"]),
            "HIGH": len(b["HIGH"]),
            "MEDIUM": len(b["MEDIUM"]),
            "LOW": len(b["LOW"]),
            "INFO": len(b["INFO"]),
        }
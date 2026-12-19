# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/recon_nuclei.py — REPLACE. Better parsing, severity tally, results saved.
import subprocess
import json
import os
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "recon_nuclei",
    "category": "recon",
    "description": "Nuclei scan — JSONL parse, severity tally, per-workspace save",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "TAGS": "cve",
    "SEVERITY": "critical,high,medium",
    "TIMEOUT": "300",
    "EXTRA_ARGS": "",
    "SAVE_JSONL": "yes",
}
REQUIRED = ["TARGET"]


def _available():
    try:
        subprocess.check_output(["nuclei", "-version"], timeout=5, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def run(options, findings=None):
    target = options["TARGET"].strip()
    tags = options.get("TAGS", "cve").strip()
    severity = options.get("SEVERITY", "critical,high,medium").strip()
    timeout = int(options.get("TIMEOUT", "300"))
    extra = options.get("EXTRA_ARGS", "").strip()
    save_jsonl = options.get("SAVE_JSONL", "yes").lower() == "yes"

    module("NUCLEI SCAN")
    info(f"Target: {target}")
    info(f"Tags: {tags}  |  Severity: {severity}")

    if not _available():
        err("nuclei not on PATH")
        info("install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
        info("termux alt: pkg install golang && go install ...")
        return

    cmd = ["nuclei", "-u", target, "-tags", tags, "-severity", severity,
           "-jsonl", "-silent", "-no-color"]
    if extra:
        cmd += extra.split()

    info(f"running: {' '.join(cmd)}")
    divider()

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        warn(f"nuclei timed out after {timeout}s — raise TIMEOUT")
        return
    except Exception as e:
        err(f"nuclei error: {e}")
        return

    sev_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    hits = 0
    saved_lines = []
    seen = set()

    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue

        tmpl_id = j.get("template-id", "?")
        name = (j.get("info", {}).get("name") or "")[:100]
        sev = (j.get("info", {}).get("severity") or "info").lower()
        matched = j.get("matched-at") or j.get("host") or target
        sig = (tmpl_id, matched)
        if sig in seen:
            continue
        seen.add(sig)

        sev_count[sev] = sev_count.get(sev, 0) + 1
        out = f"[{sev.upper():<8}] {tmpl_id}  @  {matched}"
        if sev in ("critical", "high"):
            found(out); hits += 1
        elif sev == "medium":
            warn(out)
        else:
            info(out)
        if name:
            print(f"          {C.DIM}{name}{C.RESET}")
        saved_lines.append(line)

        if findings:
            findings.add_vuln({
                "type": f"nuclei_{sev}",
                "url": matched,
                "detail": f"{tmpl_id} — {name}",
            }, severity=sev.upper())

    divider()
    info(f"severity breakdown: " + "  ".join(f"{k}={v}" for k, v in sev_count.items() if v))

    if save_jsonl and saved_lines:
        ws = findings.workspace if findings else "default"
        outdir = f"workspaces/{ws}/output"
        os.makedirs(outdir, exist_ok=True)
        p = f"{outdir}/nuclei_{int(time.time())}.jsonl"
        with open(p, "w") as f:
            f.write("\n".join(saved_lines))
        info(f"saved: {p}")

    if hits:
        success(f"nuclei scan complete — {hits} critical/high")
    else:
        info("nuclei scan complete — no critical/high")


import time  # noqa: E402
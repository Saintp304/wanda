# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_docker_api.py — NEW FILE. Exposed Docker API check.
import urllib.request
import urllib.error
import json
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_docker_api",
    "category": "web",
    "description": "Docker daemon — exposed API, containers, images, RCE",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "RPORT": "2375",
    "USE_TLS": "auto",  # auto | yes | no
}
REQUIRED = ["TARGET"]


def _try_api(client, base):
    r = client.get(base + "/version", timeout=10)
    if r.ok and r.status == 200 and '"ApiVersion"' in (r.body or ""):
        return True
    return False


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        # strip port for base host
        host = target.split(":")[0].split("/")[0]
        port = options.get("RPORT", "2375")
        schemes = ["http://" + host + ":" + port, "https://" + host + ":" + port]
    else:
        schemes = [target]

    client = get_client(findings.workspace if findings else "default")
    module("DOCKER API CHECK")
    info(f"Target: {target}")

    working = None
    for base in schemes:
        info(f"testing: {base}")
        try:
            r = client.get(base + "/version", timeout=8)
            if r.ok and r.status == 200 and '"ApiVersion"' in (r.body or ""):
                working = base
                found(f"DOCKER DAEMON EXPOSED at {base}")
                break
        except Exception:
            pass

    if not working:
        info("no Docker daemon found on this target")
        return

    # fetch version info
    r = client.get(working + "/version")
    if r.ok:
        try:
            v = json.loads(r.body)
            info(f"Docker version: {v.get('Version', '?')}")
            info(f"API version: {v.get('ApiVersion', '?')}")
            info(f"OS/Arch: {v.get('Os', '?')}/{v.get('Arch', '?')}")
        except Exception:
            pass

    divider()
    info("enumerating containers...")
    r = client.get(working + "/containers/json?all=1")
    if r.ok:
        try:
            containers = json.loads(r.body)
            found(f"{len(containers)} container(s) visible")
            for c in containers[:10]:
                name = c.get("Names", ["?"])[0].lstrip("/")
                image = c.get("Image", "?")
                state = c.get("State", "?")
                print(f"  {C.CYAN}{name[:30]:30}{C.RESET} {state:10} {image[:60]}")
                if findings:
                    findings.add_vuln({
                        "type": "docker_container",
                        "url": working,
                        "detail": f"{name} ({image}) — {state}",
                    }, severity="INFO")
        except Exception as e:
            warn(f"container parse error: {e}")

    divider()
    info("enumerating images...")
    r = client.get(working + "/images/json")
    if r.ok:
        try:
            images = json.loads(r.body)
            info(f"{len(images)} image(s)")
        except Exception:
            pass

    divider()
    if findings:
        findings.add_vuln({
            "type": "docker_api_exposed",
            "url": working,
            "detail": "Docker daemon API exposed without auth — full RCE possible",
        }, severity="CRITICAL")

    success("Docker API check complete")
    info("next step: containers API allows starting new containers")
    info("  try: POST /containers/create?name=wanda with privileged container")
    info("  then: POST /containers/wanda/start")
    info("manual command: docker -H tcp://<host>:2375 ps")

# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_rabbitmq.py — NEW FILE. RabbitMQ checks.
import urllib.request
import urllib.error
import json
import base64
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_rabbitmq",
    "category": "web",
    "description": "RabbitMQ — management API, default creds, users, queues",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "RPORT": "15672",
    "USER": "guest",
    "PASSWORD": "guest",
}
REQUIRED = ["TARGET"]


def run(options, findings=None):
    target = options["TARGET"].strip().split(":")[0]
    if target.startswith("http"):
        import urllib.parse
        target = urllib.parse.urlparse(target).hostname or target
    port = options.get("RPORT", "15672")
    user = options.get("USER", "guest")
    password = options.get("PASSWORD", "guest")

    client = get_client(findings.workspace if findings else "default")
    module("RABBITMQ CHECK")
    info(f"Target: http://{target}:{port}")

    base = f"http://{target}:{port}"

    # 1. detect RabbitMQ
    try:
        r = client.get(base + "/api/overview", timeout=10)
        if not r.ok:
            err(f"cannot reach: {r.error}")
            return
    except Exception as e:
        err(f"request error: {e}")
        return

    if r.status == 401:
        info("management API requires auth — trying default credentials")
    elif r.status == 200:
        found("RABBITMQ MANAGEMENT API EXPOSED (no auth)")
        if findings:
            findings.add_vuln({
                "type": "rabbitmq_unauth",
                "url": base,
                "detail": "RabbitMQ management API accessible without auth",
            }, severity="HIGH")

    divider()
    info(f"trying credentials: {user}:{password}")
    creds = base64.b64encode(f"{user}:{password}".encode()).decode()
    r2 = client.get(base + "/api/overview", headers={"Authorization": f"Basic {creds}"}, timeout=8)
    if r2.ok and r2.status == 200:
        found(f"DEFAULT CREDENTIALS WORK: {user}:{password}")
        if findings:
            findings.add_cred(user, password, f"http://{target}:{port}", service="rabbitmq")

        try:
            data = json.loads(r2.body)
            info(f"RabbitMQ version: {data.get('rabbitmq_version', '?')}")
            info(f"Erlang: {data.get('erlang_version', '?')}")
        except Exception:
            pass

        divider()
        info("enumerating users, queues, exchanges...")

        for endpoint in ["/api/users", "/api/queues", "/api/exchanges", "/api/vhosts"]:
            try:
                r = client.get(base + endpoint, headers={"Authorization": f"Basic {creds}"}, timeout=8)
                if r.ok and r.status == 200:
                    try:
                        data = json.loads(r.body)
                        info(f"  {endpoint}: {len(data)} item(s)")
                    except Exception:
                        pass
            except Exception:
                pass

    divider()
    success("RabbitMQ check complete")

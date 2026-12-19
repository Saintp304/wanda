# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/infra_elk.py — NEW FILE. Elasticsearch/Kibana/Logstash checks.
import urllib.request
import urllib.error
import json
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "infra_elk",
    "category": "web",
    "description": "ELK stack — Elasticsearch, Kibana, unauth access",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "RPORT_ES": "9200",
    "RPORT_KIBANA": "5601",
    "RPORT_LOGSTASH": "9600",
}
REQUIRED = ["TARGET"]


def _detect_elastic(client, base, port, findings):
    """Check Elasticsearch."""
    url = f"{base}:{port}"
    info(f"testing ES: {url}")
    try:
        r = client.get(url, timeout=8)
        if not r.ok:
            info(f"  status: {r.status if r.ok else 'error'}")
            return False
        if r.status == 200 and '"version"' in (r.body or "") and '"lucene_version"' in (r.body or ""):
            found(f"ELASTICSEARCH at {url}")
            try:
                v = json.loads(r.body)
                info(f"  version: {v.get('version', {}).get('number', '?')}")
                info(f"  cluster: {v.get('cluster_name', '?')}")
            except Exception:
                pass
            if findings:
                findings.add_vuln({
                    "type": "elasticsearch_unauth",
                    "url": url,
                    "detail": "Elasticsearch accessible without auth",
                }, severity="CRITICAL")
            return True
    except Exception:
        pass
    return False


def _detect_kibana(client, base, port, findings):
    """Check Kibana."""
    url = f"{base}:{port}"
    info(f"testing Kibana: {url}")
    try:
        r = client.get(url + "/api/status", timeout=8)
        if r.ok and r.status == 200 and ("kibana" in (r.body or "").lower() or "opensearch" in (r.body or "").lower()):
            found(f"KIBANA at {url}")
            if findings:
                findings.add_vuln({
                    "type": "kibana_unauth",
                    "url": url,
                    "detail": "Kibana accessible without auth",
                }, severity="HIGH")
            return True
    except Exception:
        pass
    return False


def run(options, findings=None):
    target = options["TARGET"].strip().split(":")[0]
    if target.startswith("http"):
        import urllib.parse
        target = urllib.parse.urlparse(target).hostname or target
    base = "http://" + target
    port_es = options.get("RPORT_ES", "9200")
    port_kibana = options.get("RPORT_KIBANA", "5601")

    client = get_client(findings.workspace if findings else "default")
    module("ELK STACK CHECK")
    info(f"Host: {target}")

    hits = 0
    if _detect_elastic(client, base, port_es, findings):
        hits += 1
        # enumerate indices if ES accessible
        divider()
        info("enumerating indices...")
        try:
            r = client.get(f"{base}:{port_es}/_cat/indices?v", timeout=8)
            if r.ok and r.status == 200:
                info("indices:")
                for line in (r.body or "").splitlines()[:20]:
                    print(f"  {C.CYAN}{line[:100]}{C.RESET}")
        except Exception:
            pass

    divider()
    if _detect_kibana(client, base, port_kibana, findings):
        hits += 1

    divider()
    if hits:
        success(f"ELK stack — {hits} service(s) exposed")
    else:
        info("no ELK services found")

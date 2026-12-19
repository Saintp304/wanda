# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/web_graphql.py — REPLACE. Auto-expands endpoints from findings.
import urllib.parse
import json
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "web_graphql",
    "category": "web",
    "description": "GraphQL probe — auto-expands endpoints from findings",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"TARGET": None, "EXPAND": "yes"}
REQUIRED = ["TARGET"]

ENDPOINTS = ["/graphql", "/graphiql", "/api/graphql", "/api/v1/graphql",
             "/v1/graphql", "/query", "/gql"]
INTROSPECTION = {"query": "{__schema{types{name kind fields{name}}}}"}
TYPENAME = {"query": "{__typename}"}


def _test(client, url, findings):
    r = client.post(url, json_body=TYPENAME, headers={"Accept": "application/json"})
    if not r.ok or r.status != 200 or '"__typename"' not in r.body:
        return 0
    found(f"GraphQL live: {url}")
    hits = 1
    r2 = client.post(url, json_body=INTROSPECTION, headers={"Accept": "application/json"})
    if r2.ok and "__schema" in r2.body:
        found(f"  introspection ENABLED at {url}")
        if findings:
            findings.add_vuln({"type": "graphql_introspection", "url": url,
                               "detail": "full schema exposed"}, severity="MEDIUM")
        hits += 1
    return hits


def run(options, findings=None):
    given = options["TARGET"].strip()
    expand = options.get("EXPAND", "yes").lower() == "yes"
    client = get_client(findings.workspace if findings else "default")
    module("GRAPHQL PROBE")
    info(f"Input: {given}")

    if expand and findings:
        bases = set()
        for u in findings.expand_targets(given, mode="urls")[:15]:
            p = urllib.parse.urlparse(u)
            bases.add(f"{p.scheme}://{p.netloc}")
        endpoints = [b + ep for b in bases for ep in ENDPOINTS]
        info(f"findings expansion: {len(bases)} base(s), {len(endpoints)} endpoint(s) to test")
    else:
        if any(x in given for x in ("/graphql", "/graphiql")):
            endpoints = [given]
        else:
            base = given.rstrip("/")
            endpoints = [base + ep for ep in ENDPOINTS]
        info(f"testing {len(endpoints)} endpoint(s)")

    divider()
    total = 0
    for i, ep in enumerate(endpoints[:40], 1):
        info(f"[{i}/{min(len(endpoints), 40)}] {ep}")
        try:
            total += _test(client, ep, findings)
        except Exception as e:
            warn(f"  error: {e}")
        if total > 0:
            break  # one live endpoint is enough

    divider()
    if total:
        success(f"GraphQL probe — {total} finding(s)")
    else:
        info("GraphQL probe — no endpoints")
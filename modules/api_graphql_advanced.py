# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/api_graphql_advanced.py — NEW FILE. Advanced GraphQL tests.
import urllib.parse
import json
import time
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "api_graphql_advanced",
    "category": "web",
    "description": "GraphQL advanced — aliasing, batching, mutations, directive attacks",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "TARGET": None,
    "ENDPOINT": "/graphql",
    "TEST_BATCHING": "yes",
    "TEST_ALIASING": "yes",
    "TEST_INTROSPECTION": "yes",
    "TEST_DIRECTIVES": "yes",
}
REQUIRED = ["TARGET"]


def _post(client, url, query, extra=None):
    payload = {"query": query}
    if extra:
        payload.update(extra)
    try:
        return client.post(url, json_body=payload)
    except Exception:
        return None


def run(options, findings=None):
    target = options["TARGET"].strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    endpoint_path = options.get("ENDPOINT", "/graphql")
    endpoint = target + endpoint_path if not target.endswith(endpoint_path) else target

    client = get_client(findings.workspace if findings else "default")
    module("GRAPHQL ADVANCED TESTS")
    info(f"Endpoint: {endpoint}")

    # verify endpoint
    r0 = _post(client, endpoint, "{__typename}")
    if not r0 or not r0.ok:
        err("endpoint not responding")
        return
    if '"__typename"' not in (r0.body or ""):
        warn("endpoint doesn't look like GraphQL")
        return
    found("GraphQL endpoint confirmed")

    divider()
    # 1. Aliasing — many queries in one
    if options.get("TEST_ALIASING", "yes").lower() == "yes":
        info("testing query aliasing...")
        # send 10 alias queries at once
        queries = "\n".join(f"q{i}: __typename" for i in range(10))
        r = _post(client, endpoint, "{" + queries + "}")
        if r and r.ok:
            try:
                d = r.json() or {}
                if d.get("data") and len(d.get("data", {})) >= 5:
                    found("QUERY ALIASING ACCEPTED — can bypass rate limits")
                    if findings:
                        findings.add_vuln({
                            "type": "graphql_aliasing",
                            "url": endpoint,
                            "detail": f"accepted {len(d['data'])} aliased queries in one request",
                        }, severity="MEDIUM")
            except Exception:
                pass

    # 2. Batching — array of queries
    if options.get("TEST_BATCHING", "yes").lower() == "yes":
        info("testing query batching...")
        batch = [{"query": "{__typename}"}] * 5
        r = client.post(endpoint, json_body=batch)
        if r and r.ok and '"data"' in (r.body or ""):
            found("QUERY BATCHING ACCEPTED")
            if findings:
                findings.add_vuln({
                    "type": "graphql_batching",
                    "url": endpoint,
                    "detail": "batch array accepted",
                }, severity="LOW")

    # 3. Introspection
    if options.get("TEST_INTROSPECTION", "yes").lower() == "yes":
        info("testing introspection...")
        r = _post(client, endpoint, "{__schema{types{name}}}")
        if r and r.ok and "__schema" in (r.body or ""):
            found("INTROSPECTION ENABLED")
            if findings:
                findings.add_vuln({
                    "type": "graphql_introspection",
                    "url": endpoint,
                    "detail": "introspection enabled — full schema leak",
                }, severity="MEDIUM")

    # 4. Directive attacks
    if options.get("TEST_DIRECTIVES", "yes").lower() == "yes":
        info("testing directive injection...")
        # __schema directive to see if custom directives are allowed
        payloads = [
            "{__typename @include(if: true)}",
            "{__typename @deprecated}",
            "{__typename @skip(if: false)}",
        ]
        for p in payloads:
            r = _post(client, endpoint, p)
            if r and r.ok and '"__typename"' in (r.body or ""):
                info(f"  directive supported: {p[:60]}")

    divider()
    success("GraphQL advanced tests complete")

# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# core/targets.py — NEW FILE. Creates core/targets.py
# Target expansion helper: given a host/url, build full URL list from findings.
import urllib.parse


def _host(url):
    try:
        return urllib.parse.urlparse(url).hostname or ""
    except Exception:
        return ""


def _norm_host(h):
    return (h or "").strip().lower().rstrip("/")


def _scheme_port_to_url(host, port):
    if port in (443, 8443, 9443):
        return f"https://{host}:{port}"
    if port == 80:
        return f"http://{host}"
    return f"http://{host}:{port}"


def expand_targets(given, findings, mode="urls"):
    """Build a list of concrete URLs to test from a given target + findings.

    given: a host ('target.com'), a URL ('http://target.com:8080/page?id=1'),
           or a full path. Whatever Operator typed.
    findings: Findings instance (may be None — then we just return [given]).
    mode: 'urls' (default) = return all URLs to test
          'ports' = return ports
          'hosts' = return hostnames

    Returns a deduped list of strings. Never returns empty for a non-empty input.
    """
    given = str(given or "").strip()
    if not given:
        return []

    # normalize what was given
    has_scheme = "://" in given
    parsed = urllib.parse.urlparse(given if has_scheme else "http://" + given)
    host = _norm_host(parsed.hostname or given.split("/")[0].split(":")[0])
    path_query = ""
    if parsed.path and parsed.path != "/":
        path_query += parsed.path
    if parsed.query:
        path_query += "?" + parsed.query

    if findings is None:
        return [given]

    data = findings.data
    hosts = [_norm_host(h) for h in data.get("hosts", [])]
    open_ports = data.get("open_ports", {})
    urls = data.get("urls", [])
    paths = data.get("discovered_paths", {})

    if mode == "ports":
        result = []
        for h, ports in open_ports.items():
            if _norm_host(h) == host or _norm_host(h).endswith("." + host):
                result.extend(ports)
        return sorted(set(result))

    if mode == "hosts":
        result = set()
        for h in hosts:
            if h == host or h.endswith("." + host):
                result.add(h)
        if host:
            result.add(host)
        return sorted(result)

    # mode == 'urls' — build everything worth trying
    out = set()

    # 1. the given target itself, exactly as given
    if given:
        out.add(given if has_scheme else "http://" + given)

    # 2. ports discovered for this host → build base URLs
    ports_for_host = []
    for h, ports in open_ports.items():
        if _norm_host(h) == host:
            ports_for_host.extend(ports)
    for p in ports_for_host:
        base = _scheme_port_to_url(host, p)
        out.add(base + path_query if path_query else base)
        # if there was a path on the given target, also try without it
        if path_query:
            out.add(base)

    # 3. URLs already discovered for this host
    for u in urls:
        if _host(u) == host:
            out.add(u)

    # 4. discovered paths for this host (build URLs)
    for base, plist in paths.items():
        if _host(base) == host:
            for p in plist:
                out.add(base.rstrip("/") + "/" + p.lstrip("/"))

    # 5. subdomains of this host → add their root URLs
    for h in hosts:
        if h != host and h.endswith("." + host):
            out.add("http://" + h)
            out.add("https://" + h)

    # dedup, keep ordered by discovery
    result = []
    seen = set()
    for u in out:
        key = u.rstrip("/")
        if key not in seen:
            seen.add(key)
            result.append(u)

    return result


def summary(given, findings):
    """Quick human-readable summary of what expansion would do."""
    if findings is None:
        return "no findings available"
    urls = expand_targets(given, findings, mode="urls")
    ports = expand_targets(given, findings, mode="ports")
    hosts = expand_targets(given, findings, mode="hosts")
    return f"{len(urls)} URL(s), {len(ports)} port(s), {len(hosts)} host(s)"
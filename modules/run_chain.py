# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/run_chain.py — NEW FILE. Creates modules/run_chain.py
# Runs a named chain of modules in order. Findings populate as it goes.
import time
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "run_chain",
    "category": "util",
    "description": "Run a named chain of modules in sequence — feeds findings forward",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "CHAIN": "web",       # web | recon | vuln | full | api | cred
    "TARGET": None,
    "STOP_ON_ERROR": "no",
    "PAUSE": "0",         # seconds between modules
}
REQUIRED = ["CHAIN", "TARGET"]

# Each chain is a list of (module_name, extra_options_fn) tuples.
# extra_options_fn(target, findings) returns a dict of options to override.
CHAINS = {
    "recon": [
        ("recon_portscan", lambda t, f: {"RHOST": _host(t)}),
        ("recon_headers", lambda t, f: {"TARGET": _url(t)}),
        ("recon_dns", lambda t, f: {"RHOST": _host(t)}),
        ("web_tech", lambda t, f: {"TARGET": _url(t)}),
        ("recon_subdomains", lambda t, f: {"RHOST": _host(t)}),
    ],
    "web": [
        ("recon_portscan", lambda t, f: {"RHOST": _host(t)}),
        ("recon_headers", lambda t, f: {"TARGET": _url(t)}),
        ("web_crawler", lambda t, f: {"TARGET": _url(t)}),
        ("web_param_mine", lambda t, f: {"TARGET": _url(t)}),
        ("web_exposed_files", lambda t, f: {"TARGET": _url(t)}),
        ("web_dirbust", lambda t, f: {"TARGET": _url(t)}),
        ("web_openapi", lambda t, f: {"TARGET": _url(t)}),
        ("web_sqli", lambda t, f: {"TARGET": t}),
        ("web_xss", lambda t, f: {"TARGET": t}),
        ("web_lfi", lambda t, f: {"TARGET": t}),
        ("web_ssrf", lambda t, f: {"TARGET": t}),
        ("web_cors", lambda t, f: {"TARGET": t}),
        ("web_openredirect", lambda t, f: {"TARGET": t}),
        ("web_crlf", lambda t, f: {"TARGET": t}),
        ("web_jwt", lambda t, f: {"TARGET": t}),
        ("web_graphql", lambda t, f: {"TARGET": t}),
        ("web_xxe", lambda t, f: {"TARGET": t}),
        ("web_hostheader", lambda t, f: {"TARGET": _url(t)}),
        ("web_ratelimit", lambda t, f: {"TARGET": _url(t)}),
        ("web_csrf", lambda t, f: {"TARGET": _url(t)}),
    ],
    "vuln": [
        ("web_crawler", lambda t, f: {"TARGET": _url(t)}),
        ("web_param_mine", lambda t, f: {"TARGET": _url(t)}),
        ("web_sqli", lambda t, f: {"TARGET": t}),
        ("web_xss", lambda t, f: {"TARGET": t}),
        ("web_lfi", lambda t, f: {"TARGET": t}),
        ("web_ssrf", lambda t, f: {"TARGET": t}),
        ("web_xxe", lambda t, f: {"TARGET": t}),
        ("web_cors", lambda t, f: {"TARGET": t}),
        ("web_openredirect", lambda t, f: {"TARGET": t}),
        ("web_crlf", lambda t, f: {"TARGET": t}),
        ("web_jwt", lambda t, f: {"TARGET": t}),
        ("web_graphql", lambda t, f: {"TARGET": t}),
        ("web_hostheader", lambda t, f: {"TARGET": _url(t)}),
    ],
    "api": [
        ("web_headers", lambda t, f: {"TARGET": _url(t)}),
        ("web_openapi", lambda t, f: {"TARGET": _url(t)}),
        ("web_graphql", lambda t, f: {"TARGET": t}),
        ("web_cors", lambda t, f: {"TARGET": t}),
        ("web_jwt", lambda t, f: {"TARGET": t}),
        ("web_ratelimit", lambda t, f: {"TARGET": _url(t)}),
    ],
    "full": [
        ("recon_portscan", lambda t, f: {"RHOST": _host(t), "TOP_PORTS": "yes"}),
        ("recon_headers", lambda t, f: {"TARGET": _url(t)}),
        ("recon_dns", lambda t, f: {"RHOST": _host(t)}),
        ("web_tech", lambda t, f: {"TARGET": _url(t)}),
        ("recon_subdomains", lambda t, f: {"RHOST": _host(t)}),
        ("recon_subdomain_takeover", lambda t, f: {"RHOST": _host(t)}),
        ("web_crawler", lambda t, f: {"TARGET": _url(t)}),
        ("web_param_mine", lambda t, f: {"TARGET": _url(t)}),
        ("web_exposed_files", lambda t, f: {"TARGET": _url(t)}),
        ("web_dirbust", lambda t, f: {"TARGET": _url(t)}),
        ("web_openapi", lambda t, f: {"TARGET": _url(t)}),
        ("web_sqli", lambda t, f: {"TARGET": t}),
        ("web_xss", lambda t, f: {"TARGET": t}),
        ("web_lfi", lambda t, f: {"TARGET": t}),
        ("web_ssrf", lambda t, f: {"TARGET": t}),
        ("web_cors", lambda t, f: {"TARGET": t}),
        ("web_openredirect", lambda t, f: {"TARGET": t}),
        ("web_crlf", lambda t, f: {"TARGET": t}),
        ("web_jwt", lambda t, f: {"TARGET": t}),
        ("web_graphql", lambda t, f: {"TARGET": t}),
        ("web_xxe", lambda t, f: {"TARGET": t}),
        ("web_hostheader", lambda t, f: {"TARGET": _url(t)}),
        ("web_ratelimit", lambda t, f: {"TARGET": _url(t)}),
        ("web_csrf", lambda t, f: {"TARGET": _url(t)}),
        ("recon_nuclei", lambda t, f: {"TARGET": _url(t)}),
    ],
    "cred": [
        ("recon_portscan", lambda t, f: {"RHOST": _host(t)}),
        ("web_cred_form", lambda t, f: {"TARGET": _url(t) + "/login"}),
        ("web_default_creds", lambda t, f: {"TARGET": _url(t) + "/login"}),
        ("cred_ssh_brute", lambda t, f: {"RHOST": _host(t)}),
        ("cred_mysql_brute", lambda t, f: {"RHOST": _host(t)}),
    ],
}


def _host(target):
    if "://" in target:
        from urllib.parse import urlparse
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]


def _url(target):
    if "://" in target:
        return target
    return "http://" + target


def run(options, findings=None):
    chain_name = options["CHAIN"].strip().lower()
    target = options["TARGET"].strip()
    stop_on_error = options.get("STOP_ON_ERROR", "no").lower() == "yes"
    pause = float(options.get("PAUSE", "0"))

    module("RUN CHAIN")
    info(f"Chain: {chain_name}")
    info(f"Target: {target}")

    if chain_name not in CHAINS:
        err(f"unknown chain: {chain_name}")
        info(f"available: {', '.join(CHAINS.keys())}")
        return

    chain = CHAINS[chain_name]
    info(f"Steps: {len(chain)} module(s)")
    info(f"Pause between modules: {pause}s")

    # get registry to look up modules
    from core.registry import get_registry
    reg = get_registry()

    divider()
    start_time = time.time()
    ran = 0
    errored = 0
    skipped = 0

    for i, (mod_name, opt_fn) in enumerate(chain, 1):
        print(f"\n{C.BOLD}{C.MAGENTA}[{i}/{len(chain)}] {mod_name}{C.RESET}")

        rec = reg.get(mod_name)
        if not rec:
            warn(f"  module '{mod_name}' not registered — skipped")
            skipped += 1
            continue
        if not rec.enabled:
            warn(f"  module '{mod_name}' disabled — skipped")
            skipped += 1
            continue

        # build options
        try:
            overrides = opt_fn(target, findings)
        except Exception as e:
            warn(f"  option builder failed: {e}")
            overrides = {}

        opts = dict(rec.options)
        opts.update(overrides)

        # validate required
        missing = [k for k in rec.required if not opts.get(k)]
        if missing:
            warn(f"  missing required options: {', '.join(missing)} — skipped")
            skipped += 1
            continue

        # run
        try:
            t0 = time.time()
            rec.run(opts, findings)
            elapsed = time.time() - t0
            ran += 1
            if elapsed > 5:
                info(f"  took {elapsed:.1f}s")
        except KeyboardInterrupt:
            warn("  interrupted — stopping chain")
            break
        except Exception as e:
            errored += 1
            warn(f"  error: {e}")
            if stop_on_error:
                warn("STOP_ON_ERROR=yes — halting chain")
                break

        if pause and i < len(chain):
            time.sleep(pause)

    elapsed = time.time() - start_time
    divider()
    info(f"chain complete: {ran} ran, {errored} errored, {skipped} skipped in {elapsed:.1f}s")

    if findings:
        s = findings.summary()
        info(f"findings now: hosts={s['hosts']} ports={s['ports']} urls={s['urls']} "
             f"paths={s['paths']} vulns: C={s['CRITICAL']} H={s['HIGH']} M={s['MEDIUM']}")

    divider()
    success(f"chain '{chain_name}' complete")

    print(f"\n{C.CYAN}[*]{C.RESET} Next:")
    print(f"    show summary")
    print(f"    report all")
    print(f"    show findings")
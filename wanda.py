#!/usr/bin/env python3
# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# wanda.py — REPLACE. Clean menu + short_desc support.
import cmd2
import os
import json
from datetime import datetime

from core.registry import get_registry, reload_registry
from core.scope import in_scope, list_scope
from core.findings import Findings
from core.sessions import Sessions
from core.colors import C, info, found, warn, err, module, colorize
from core.http import get_client, reset_client

# ═══════════════════════════════════════════════════════════
# Wanda — personal hacking console
# Created by: Saintpeters11  (edit this line)
# GitHub: github.com/Saintp304/wanda  (edit this line)
# © 2026 Saintpeters11. All rights reserved.
# ═══════════════════════════════════════════════════════════

OWNER_NAME = "Saintpeters11"           # <- edit
OWNER_HANDLE = "saintp304"      # <- edit
OWNER_YEAR = "2026"
OWNER_CONTACT = "github.com/saintp304/wanda"  # <- edit
ORIGINAL_SIG = "71ce0d63867d"

# ── integrity signature (shown in banner) ─────────────────
def _integrity_signature():
    """Show original vs modified status. Uses signature embedded in this file."""
    import hashlib, os, re
    try:
        with open(os.path.abspath(__file__), "r") as f:
            content = f.read()
        m = re.search(r'ORIGINAL_SIG = "([^"]+)"', content)
        if not m:
            return "unsigned build"
        original = m.group(1)
        cleaned = re.sub(r'\nORIGINAL_SIG = "[^"]+"', '', content)
        current = hashlib.sha256(cleaned.encode()).hexdigest()[:12]
        if current == original:
            return f"original build  [{current}]"
        return f"modified copy  [{current}]  — original by " + __import__("base64").b64decode("U2FpbnRwZXRlcnMxMSAoQHNhaW50cDMwNCk=").decode()
    except Exception as e:
        return f"unknown ({e})"


BANNER = (
    f"""\n{C.GREEN}"""
    r"""
     ██     ██  █████  ███    ██ ██████   █████
     ██     ██ ██   ██ ████   ██ ██   ██ ██   ██
     ██  █  ██ ███████ ██ ██  ██ ██   ██ ███████
     ██ ███ ██ ██   ██ ██  ██ ██ ██   ██ ██   ██
      ███ ███  ██   ██ ██   ████ ██████  ██   ██
"""
    + f"""{C.RESET}{C.DIM}        personal hacking console{C.RESET}\n"""
    + f"""{C.CYAN}        created by {OWNER_NAME} (@{OWNER_HANDLE}){C.RESET}\n"""
    + f"""{C.DIM}        {OWNER_CONTACT}  ·  © {OWNER_YEAR}{C.RESET}\n"""
)

OPTION_HELP = {
    "TARGET": "URL or host to test (e.g. http://site.com/page?id=1)",
    "RHOST": "Host name or IP address",
    "HOST": "Host name",
    "PRODUCT": "Product name (e.g. nginx, php, wordpress)",
    "VERSION": "Product version (optional)",
    "EXPAND": "yes = also test URLs discovered in findings; no = only what you typed",
    "MODE": "sqli: all (error+time+bool) | error (fast) | time (slow) | bool",
    "TIME_DELAY": "seconds to sleep for time-based SQLi tests",
    "DELAY": "seconds between requests (lower = faster but louder)",
    "THREADS": "parallel workers (higher = faster, more chance of rate limit)",
    "MAX_ATTEMPTS": "stop after this many passwords",
    "STOP_ON_FOUND": "yes = stop after first hit",
    "RETRY_ON_LIMIT": "yes = back off and retry when server rate-limits",
    "TOP_PORTS": "yes = scan 1000 known ports (slow); no = only PORTS list (fast)",
    "PORTS": "comma-separated port list",
    "BANNER": "yes = try to grab service banner",
    "BANNER_TIMEOUT": "seconds to wait for banner",
    "AXFR": "yes = attempt DNS zone transfer",
    "SOURCES": "subdomain sources: crtsh, hackertarget, certspotter",
    "WORDLIST": "path to wordlist file",
    "PASSWORDS": "comma-separated passwords",
    "USER": "username to try",
    "MIN_SIZE": "ignore 200 responses smaller than this many bytes",
    "SHOW_PROTECTED": "yes = show 401/403 responses",
    "EXTENSIONS": "comma-separated extensions to append in dirbust",
    "ATTACK_ORIGIN": "fake origin for CORS tests",
    "COLLAB_HOST": "your own callback host (interact.sh, Burp collab) for OOB",
    "WEAK_SECRETS": "comma-separated guesses for JWT HMAC secret",
    "TEST_NONE_ACCEPT": "yes = try none-alg token against server",
    "TEST_KID_INJECT": "yes = test kid path traversal",
    "MAX_PAGES": "how many pages to crawl",
    "MAX_DEPTH": "how deep to follow links (0=page, 1=links, 2=links-of-links)",
    "SAME_HOST": "yes = stay on same domain",
    "FIND_JS": "yes = collect <script src> URLs from every page",
    "SAVE_JS": "yes = save JS files to workspaces/<ws>/output/js/",
    "MAX_FILES": "cap on how many JS files to analyze",
    "USE_COMMON": "yes = add 40 common param names",
    "MAX_ENDPOINTS": "how many API endpoints to print",
    "MAX_RESULTS": "how many CVEs to show",
    "MIN_CVSS": "only show CVEs with CVSS >= this value",
    "CACHE_HOURS": "hours before NVD cache refreshes",
    "EXPORT_CSV": "yes = write cve_<product>.csv",
    "LPORT": "port to listen / connect to",
    "LHOST": "host to listen / connect back to",
    "TYPE": "payload type (bash, php, python, nc, perl, ruby, ...)",
    "ENCODE": "yes = URL-encode the payload",
    "B64": "yes = base64-encode the payload",
    "MAX_CONNS": "how many reverse shells to accept",
    "SESSION_ID": "session ID to interact with",
    "COMMAND": "command to send to session",
    "WAIT": "seconds to wait for session output",
    "SINCE_OFFSET": "byte offset to read from",
    "SCRIPT": "path to exploit script",
    "ARGS": "extra args for exploit",
    "ENV": "extra env vars: KEY=val KEY2=val2",
    "DRY_RUN": "yes = print command but don't execute",
    "CAPTURE_FILE": "yes = save stdout/stderr to output/",
    "SUBDOMAINS": "comma-separated subdomains to check",
    "TAGS": "nuclei tags (cve, exposure, misconfig, ...)",
    "SEVERITY": "nuclei severity filter",
    "SAVE_JSONL": "yes = save nuclei output to output/",
    "CHAIN": "chain name: recon | web | vuln | api | full | cred",
    "PAUSE": "seconds between chain steps",
}


def ask(label, default=""):
    hint = f" [{default}]" if default else ""
    try:
        return input(f"{C.YELLOW}{label}{hint}{C.RESET}: ").strip() or default
    except (EOFError, KeyboardInterrupt):
        return ""


def _wanda_state_path():
    return os.path.join(os.path.expanduser("~"), ".wanda_state.json")


def _load_last_workspace():
    try:
        with open(_wanda_state_path()) as f:
            return json.load(f).get("workspace", "default")
    except Exception:
        return "default"


def _save_last_workspace(ws):
    try:
        with open(_wanda_state_path(), "w") as f:
            json.dump({"workspace": ws}, f)
    except Exception:
        pass


class Wanda(cmd2.Cmd):
    prompt = "wanda> "

    def __init__(self):
        super().__init__()
        self.prompt = f"{C.GREEN}wanda>{C.RESET} "
        self.registry = get_registry()
        self.current_name = None
        self.current_rec = None
        self.options = {}
        self.workspace = _load_last_workspace()
        self._ensure_workspace("default")
        self.findings = Findings(self.workspace)
        self.sessions = Sessions(self.workspace)
        self.client = get_client(self.workspace)
        self.poutput(BANNER)
        self.poutput(f"{C.DIM}  tools: {len(self.registry.records)} modules loaded  ·  workspace: {self.workspace}{C.RESET}")
        self.poutput(f"{C.DIM}  owner: {OWNER_NAME}  ·  {OWNER_CONTACT}{C.RESET}")
        self.poutput(f"{C.DIM}  status: {_integrity_signature()}{C.RESET}")
        self.poutput("")
        if self.registry.errors:
            self.poutput(f"{C.YELLOW}[!]{C.RESET} {len(self.registry.errors)} module(s) failed to load")
            for e in self.registry.errors[:5]:
                self.poutput(f"    {C.DIM}{e}{C.RESET}")

    def poutput(self, msg="", *args, **kwargs):
        return super().poutput(colorize(str(msg)), *args, **kwargs)

    def _ensure_workspace(self, name):
        os.makedirs(f"workspaces/{name}/output", exist_ok=True)
        for f in ("scope.txt", "notes.md", "findings.json"):
            p = f"workspaces/{name}/{f}"
            if not os.path.exists(p):
                open(p, "w").close()

    def _host_of(self, target):
        try:
            from urllib.parse import urlparse
            return urlparse(target).hostname or target.split("/")[0].split(":")[0]
        except Exception:
            return target.split("/")[0].split(":")[0]

    def _run_with_target(self, mod_name, target, extra_options=None):
        rec = self.registry.get(mod_name)
        if not rec:
            self.poutput(f"[-] no module: {mod_name}")
            return
        if not rec.enabled:
            self.poutput(f"[-] {mod_name} is disabled (enable {mod_name})")
            return

        opts = dict(rec.options)
        target_key = None
        for k in ("RHOST", "TARGET", "HOST", "PRODUCT"):
            if k in opts:
                target_key = k
                break
        if target and target_key:
            opts[target_key] = target
            if target_key != "PRODUCT":
                host = self._host_of(target)
                if not in_scope(host, self.workspace):
                    ans = ask(f"{host} not in scope — add it? (y/N)", "")
                    if ans.lower() == "y":
                        with open(f"workspaces/{self.workspace}/scope.txt", "a") as f:
                            f.write(host + "\n")
                        self.poutput(f"[*] added {host} to scope")
                    else:
                        self.poutput("[!] aborted (out of scope)")
                        return
        if extra_options:
            for k, v in extra_options.items():
                if k in opts:
                    opts[k] = v

        self.current_rec = rec
        self.current_name = mod_name
        self.options = opts

        missing = [k for k in rec.required if not opts.get(k)]
        if missing:
            self.poutput(f"[-] missing required: {', '.join(missing)}")
            return

        self.poutput(f"[*] running {mod_name}" + (f" on {target}" if target else ""))
        try:
            rec.run(opts, self.findings)
        except TypeError:
            rec.run(opts)
        except KeyboardInterrupt:
            self.poutput("\n[!] interrupted")
        except Exception as e:
            self.poutput(f"[!] error: {e}")

    # ---------- guide ----------
    def do_guide(self, arg):
        """guide [topic] - plain-English walkthrough (start here if new)"""
        topic = arg.strip().lower() or "start"

        if topic in ("start", "intro", "what"):
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ WANDA — FIRST TIME HERE? ═══{C.RESET}

{C.CYAN}What is Wanda?{C.RESET}
  A web recon + vulnerability scanner. Terminal-based. Runs on Termux.
  Created by ' + OWNER_NAME + ' — see: creator
  Replaces 15+ different scripts with one tool. Keeps findings per target.

{C.CYAN}How do I run it?{C.RESET}
  1. Type:  menu
  2. Pick a category number
  3. Pick a module number
  4. Give it the target
  5. It runs. Findings are saved automatically.

{C.CYAN}Do I need to remember commands?{C.RESET}
  No. The menu asks for everything.
  If you WANT to type commands, see:  commands

{C.CYAN}Where are the results?{C.RESET}
  wanda> show summary          — counts of what was found
  wanda> show findings         — full details
  wanda> report all            — writes report.md + report.html + report.json

{C.CYAN}What do I type next?{C.RESET}
  menu                   — the easy path (recommended)
  commands               — full command cheat sheet
  show options-all       — every option for every module
  guide workflow         — see how a full session goes
  guide recon            — start with recon
  guide web              — start with web testing
  guide creds            — credential attacks
  guide report           — how to export

{C.DIM}Confused? Type: guide workflow{C.RESET}""")

        elif topic == "workflow":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ FULL SESSION WALKTHROUGH ═══{C.RESET}

{C.CYAN}Step 1 — Start a workspace{C.RESET}
  wanda> workspace mysite
  wanda> scope add target.com

{C.CYAN}Step 2 — Recon first{C.RESET}
  wanda> menu
  → 1 (recon) → 1 (recon_portscan) → target.com
  → 1 (recon) → 2 (recon_headers) → http://target.com
  → 1 (recon) → 3 (recon_dns) → target.com
  → 1 (recon) → 6 (web_tech) → http://target.com
  → 1 (recon) → 4 (recon_subdomains) → target.com

{C.CYAN}Step 3 — Web discovery{C.RESET}
  wanda> menu → 2 (web) → web_crawler → target.com
  wanda> menu → 2 (web) → web_param_mine → target.com
  wanda> menu → 2 (web) → web_exposed_files → target.com
  wanda> menu → 2 (web) → web_dirbust → target.com

{C.CYAN}Step 4 — Vulnerabilities{C.RESET}
  wanda> menu → 2 (web) → web_sqli → target.com
  wanda> menu → 2 (web) → web_xss → target.com
  wanda> menu → 2 (web) → web_lfi → target.com
  wanda> menu → 2 (web) → web_ssrf → target.com
  wanda> menu → 2 (web) → web_cors → target.com

{C.CYAN}Step 5 — Report{C.RESET}
  wanda> report all

{C.CYAN}Fast alternative — chains{C.RESET}
  wanda> run_chain recon target.com
  wanda> run_chain web target.com
  wanda> run_chain full target.com

{C.DIM}Next: guide recon | guide web | guide creds | guide chains{C.RESET}""")

        elif topic == "recon":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ RECON GUIDE ═══{C.RESET}

{C.CYAN}What recon does{C.RESET}
  Maps the target: open ports, software, subdomains, cloud provider.

{C.CYAN}Modules{C.RESET}
  recon_portscan          TCP port scan + banner grab
  recon_headers           HTTP headers + security posture
  recon_dns               DNS records + zone transfer
  web_tech                Tech fingerprint (30+ signatures)
  recon_subdomains        Subdomain discovery (3 sources)
  recon_subdomain_takeover  Dangling CNAME check
  recon_nuclei            CVE scan (needs nuclei installed)
  osint_asn               ASN lookup
  osint_cloud             Cloud provider detect
  osint_ssl               SSL/TLS certificate analysis

{C.CYAN}Key options{C.RESET}
  recon_portscan:
    TOP_PORTS=no   (default) — fast: 24 ports
    TOP_PORTS=yes  — slow: 1000 ports
    BANNER=yes     (default) — grab service banner

{C.DIM}After recon: run guide web to attack what you found{C.RESET}""")

        elif topic == "web":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ WEB TESTING GUIDE ═══{C.RESET}

{C.CYAN}Two-phase flow{C.RESET}
  PHASE 1: DISCOVERY — map what's there
    web_crawler        follows links, finds pages
    web_param_mine     collects every parameter name
    web_exposed_files  checks for .env, .git, backups
    web_dirbust        brute-forces hidden paths
    web_openapi        finds Swagger/OpenAPI specs
    web_js_analyze     pulls secrets from JS bundles

  PHASE 2: VULNERABILITIES — test what's there
    web_sqli           SQL injection
    web_xss            reflected XSS
    web_lfi            local file inclusion
    web_ssrf           server-side request forgery
    web_xxe            XML external entity
    web_cors           CORS misconfig
    web_openredirect   open redirect
    web_crlf           CRLF injection
    web_jwt            JWT issues
    web_graphql        GraphQL endpoints
    web_hostheader     Host header injection
    web_csrf           CSRF token check
    web_ratelimit      rate limit detection

{C.CYAN}Key options{C.RESET}
  EXPAND=yes (default) — test all discovered URLs
  EXPAND=no            — test only what you typed

  web_sqli MODE:
    all    (default) — error + time + bool
    error            — fast
    time             — slow, blind SQLi
    bool             — true/false diff

{C.CYAN}Chains{C.RESET}
  wanda> run_chain web target.com

{C.DIM}After web testing: report all to export findings{C.RESET}""")

        elif topic == "creds":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ CREDENTIAL ATTACKS GUIDE ═══{C.RESET}

{C.CYAN}Modules{C.RESET}
  web_cred_form     — auto-detects login type (Laravel/Livewire/WP/Django/API)
  web_default_creds — finds form, tries common passwords
  cred_ssh_brute    — SSH brute with parallel workers
  cred_mysql_brute  — MySQL brute with parallel workers

{C.CYAN}Wordlist{C.RESET}
  cred_ssh_brute / cred_mysql_brute need WORDLIST option.
  Default: /data/data/com.termux/files/home/rockyou.txt

{C.CYAN}Key options{C.RESET}
  THREADS=4          — parallel workers
  MAX_ATTEMPTS=5000  — cap on passwords
  STOP_ON_FOUND=yes  — stop after first hit
  DELAY=0.3          — seconds between attempts

{C.DIM}After finding creds: saved to findings.credentials_found{C.RESET}""")

        elif topic == "chains":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ CHAINS GUIDE ═══{C.RESET}

{C.CYAN}What chains are{C.RESET}
  Chains = groups of modules that run in order.
  Each module feeds findings to the next.

{C.CYAN}Available chains{C.RESET}
  recon    — 5 modules: portscan, headers, dns, tech, subdomains
  web      — 20 modules: everything in recon + all web modules
  vuln     — 13 modules: crawler + all vuln probes
  api      — 6 modules: headers, openapi, graphql, cors, jwt, ratelimit
  full     — 25 modules: recon + subdomain takeover + web + nuclei
  cred     — 5 modules: portscan, login form creds, ssh, mysql

{C.CYAN}Run a chain{C.RESET}
  wanda> run_chain recon target.com
  wanda> run_chain web target.com
  wanda> run_chain full target.com

{C.CYAN}List chains{C.RESET}
  wanda> chains

{C.DIM}Try: wanda> run_chain recon target.com   (smallest chain){C.RESET}""")

        elif topic == "report":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ REPORTING GUIDE ═══{C.RESET}

{C.CYAN}Commands{C.RESET}
  wanda> report md      — writes report.md
  wanda> report html    — writes report.html
  wanda> report json    — writes report.json
  wanda> report both    — md + html
  wanda> report all     — all three

{C.CYAN}Where files go{C.RESET}
  workspaces/<current-workspace>/report.md
  workspaces/<current-workspace>/report.html
  workspaces/<current-workspace>/report.json

{C.CYAN}Severity meaning{C.RESET}
  CRITICAL  — exploit now, high impact
  HIGH      — serious issue
  MEDIUM    — concerning
  LOW       — informational
  INFO      — noted for completeness

{C.DIM}Every finding has: type, url, param, detail, severity{C.RESET}""")

        elif topic == "trouble":
            self.poutput(f"""{C.BOLD}{C.GREEN}═══ TROUBLESHOOTING ═══{C.RESET}

{C.CYAN}Module won't load{C.RESET}
  wanda> show stats         — shows error count
  wanda> reload             — rescan modules dir

{C.CYAN}Target not in scope{C.RESET}
  wanda> scope list         — see current scope
  wanda> scope add target.com

{C.CYAN}Rate limited / banned{C.RESET}
  set DELAY 1.0           — 1 second between requests
  set THREADS 2           — fewer parallel workers

{C.CYAN}No findings{C.RESET}
  wanda> show summary       — check counts
  wanda> show findings      — is anything there?

{C.CYAN}Findings reset{C.RESET}
  wanda> workspace newname    — new workspace = fresh findings

{C.CYAN}Termux installs{C.RESET}
  missing ping: pkg install iputils
  missing nmap: pkg install nmap
  missing dig: pkg install dnsutils
  missing whois: pkg install whois
  missing paramiko: pip install paramiko
  missing pymysql: pip install pymysql
  missing pymongo: pip install pymongo
  missing psycopg2: pip install psycopg2-binary
  missing impacket: pip install impacket
  missing ldap3: pip install ldap3
  missing httpx: pip install httpx httpx[http2]
""")

        else:
            self.poutput("usage: guide [start|workflow|recon|web|creds|chains|report|trouble]")

    # ---------- commands ----------
    def do_list(self, arg):
        """list [category] - show modules (compact)"""
        cat_filter = arg.strip().lower()
        recs = self.registry.all()
        if cat_filter:
            recs = [r for r in recs if r.category == cat_filter]
        if not recs:
            self.poutput("[-] no modules match")
            return
        self.poutput(f"{'NAME':<26} {'CAT':<10} {'STATE':<6} SUMMARY")
        self.poutput("-" * 84)
        for r in sorted(recs, key=lambda x: (x.category, x.name)):
            state = "on" if r.enabled else "OFF"
            self.poutput(f"{r.name:<26} {r.category:<10} {state:<6} {r.short_desc}")

    def do_search(self, arg):
        """search <query> - find modules"""
        q = arg.strip()
        if not q:
            self.poutput("usage: search <query>")
            return
        hits = self.registry.search(q)
        if not hits:
            self.poutput(f"[-] no matches for '{q}'")
            return
        for r in hits:
            self.poutput(f"  {C.CYAN}{r.name:<26}{C.RESET} {C.DIM}{r.category:<10}{C.RESET} {r.short_desc}")

    def do_enable(self, arg):
        """enable <module>"""
        name = arg.strip()
        if self.registry.enable(name):
            self.poutput(f"[*] {name} enabled")
        else:
            self.poutput(f"[-] no module: {name}")

    def do_disable(self, arg):
        """disable <module>"""
        name = arg.strip()
        if self.registry.disable(name):
            self.poutput(f"[*] {name} disabled")
        else:
            self.poutput(f"[-] no module: {name}")

    def do_use(self, arg):
        """use <module> - select a module"""
        name = arg.strip()
        rec = self.registry.get(name)
        if not rec:
            self.poutput(f"[-] no module: {name}")
            return
        self.current_rec = rec
        self.current_name = name
        self.options = dict(rec.options)
        self.poutput(f"[*] using {name}")
        self.do_show("options")

    def do_show(self, arg):
        """show options|options-all|info|findings|sessions|scope|hosts|ports|stats|summary"""
        what = arg.strip().lower()
        if what == "options":
            if not self.current_rec:
                self.poutput("[-] no module selected")
                return
            self.poutput(f"{'OPTION':<18} {'REQUIRED':<10} {'DEFAULT':<22} DESCRIPTION")
            self.poutput("-" * 100)
            for k, v in self.options.items():
                req = "yes" if k in self.current_rec.required else "no"
                help_txt = OPTION_HELP.get(k, "")
                val_str = str(v) if v is not None else "<unset>"
                self.poutput(f"{k:<18} {req:<10} {val_str[:22]:<22} {help_txt[:55]}")
        elif what == "options-all":
            self._show_options_all()
        elif what == "info":
            if not self.current_rec:
                self.poutput("[-] no module selected")
                return
            for k, v in self.current_rec.info.items():
                self.poutput(f"{k:<12}: {v}")
        elif what == "findings":
            self.poutput(json.dumps(self.findings.all(), indent=2, default=str))
        elif what == "sessions":
            self.sessions.list()
        elif what == "scope":
            entries = list_scope(self.workspace)
            if not entries:
                self.poutput(f"[*] scope empty for '{self.workspace}'")
            for e in entries:
                self.poutput(f"  {e}")
        elif what == "hosts":
            for h in self.findings.data["hosts"]:
                self.poutput(f"  {h}")
        elif what == "ports":
            for h, ports in self.findings.data["open_ports"].items():
                self.poutput(f"  {h}: {', '.join(str(p) for p in ports)}")
        elif what == "stats":
            s = self.registry.stats()
            self.poutput(f"modules: {s['enabled']}/{s['total']} enabled  |  errors: {s['errors']}")
            for cat, count in sorted(s["categories"].items()):
                self.poutput(f"  {cat:<12} {count}")
        elif what == "summary":
            s = self.findings.summary()
            self.poutput(f"workspace: {self.workspace}")
            for k, v in s.items():
                self.poutput(f"  {k:<12} {v}")
        else:
            self.poutput("usage: show options|options-all|info|findings|sessions|scope|hosts|ports|stats|summary")

    def _show_options_all(self):
        recs = self.registry.all()
        if not recs:
            self.poutput("[-] no modules loaded")
            return
        by_cat = {}
        for r in recs:
            by_cat.setdefault(r.category, []).append(r)
        self.poutput(f"{C.BOLD}{C.GREEN}ALL MODULE OPTIONS{C.RESET}")
        self.poutput(f"{C.DIM}use: show options-all    (this view){C.RESET}")
        self.poutput(f"{C.DIM}     show options         (current module only){C.RESET}")
        for cat in sorted(by_cat.keys()):
            self.poutput("")
            self.poutput(f"{C.BOLD}{C.GREEN}═══ {cat.upper()} ═══{C.RESET}")
            for rec in sorted(by_cat[cat], key=lambda x: x.name):
                self.poutput("")
                self.poutput(f"  {C.CYAN}{rec.name}{C.RESET}  —  {C.DIM}{rec.short_desc}{C.RESET}")
                if not rec.options:
                    self.poutput(f"    {C.DIM}(no options){C.RESET}")
                    continue
                self.poutput(f"    {'OPTION':<18} {'REQUIRED':<9} {'DEFAULT':<22} DESCRIPTION")
                self.poutput(f"    {'-' * 90}")
                for k, v in rec.options.items():
                    req = "yes" if k in rec.required else "no"
                    help_txt = OPTION_HELP.get(k, "")
                    val_str = str(v) if v is not None else "<unset>"
                    self.poutput(f"    {k:<18} {req:<9} {val_str[:22]:<22} {help_txt[:60]}")
        self.poutput("")
        self.poutput(f"{C.DIM}Tip: 'set OPTION VALUE' changes the option for the currently selected module.{C.RESET}")

    def do_set(self, arg):
        """set <OPTION> <value>"""
        if not self.current_rec:
            self.poutput("[-] no module selected")
            return
        parts = arg.split(maxsplit=1)
        if len(parts) != 2:
            self.poutput("usage: set OPTION VALUE")
            return
        k, v = parts
        if k not in self.options:
            self.poutput(f"[-] unknown option: {k}")
            return
        self.options[k] = v
        self.poutput(f"[*] {k} => {v}")

    def do_unset(self, arg):
        """unset <OPTION>"""
        k = arg.strip()
        if k in self.options:
            self.options[k] = None
            self.poutput(f"[*] {k} cleared")

    def do_run(self, arg):
        """run - execute current module"""
        if not self.current_rec:
            self.poutput("[-] no module selected")
            return
        target = (self.options.get("RHOST") or self.options.get("TARGET")
                  or self.options.get("HOST"))
        if target and "PRODUCT" not in self.current_rec.options:
            host = self._host_of(target)
            if not in_scope(host, self.workspace):
                self.poutput(f"[!] {host} not in scope for '{self.workspace}'")
                return
        missing = [k for k in self.current_rec.required if not self.options.get(k)]
        if missing:
            self.poutput(f"[-] missing required: {', '.join(missing)}")
            return
        try:
            self.current_rec.run(self.options, self.findings)
        except TypeError:
            self.current_rec.run(self.options)
        except KeyboardInterrupt:
            self.poutput("\n[!] interrupted")
        except Exception as e:
            self.poutput(f"[!] error: {e}")

    def do_quick(self, arg):
        """quick <module> <target> [KEY=VAL ...] - one-liner"""
        parts = arg.split()
        if len(parts) < 2:
            self.poutput("usage: quick <module> <target> [KEY=VAL ...]")
            return
        mod_name, target = parts[0], parts[1]
        extra = {}
        for p in parts[2:]:
            if "=" in p:
                k, v = p.split("=", 1)
                extra[k] = v
        self._run_with_target(mod_name, target, extra or None)

    def do_run_chain(self, arg):
        """run_chain <chain> <target> [KEY=VAL ...]"""
        parts = arg.split()
        if len(parts) < 2:
            self.poutput("usage: run_chain <chain> <target> [KEY=VAL ...]")
            self.poutput("chains: recon | web | vuln | api | full | cred")
            return
        chain, target = parts[0], parts[1]
        extra = {"CHAIN": chain, "TARGET": target}
        for p in parts[2:]:
            if "=" in p:
                k, v = p.split("=", 1)
                extra[k] = v
        host = self._host_of(target)
        if not in_scope(host, self.workspace):
            ans = ask(f"{host} not in scope — add it? (y/N)", "")
            if ans.lower() == "y":
                with open(f"workspaces/{self.workspace}/scope.txt", "a") as f:
                    f.write(host + "\n")
                self.poutput(f"[*] added {host} to scope")
            else:
                self.poutput("[!] aborted (out of scope)")
                return
        rec = self.registry.get("run_chain")
        if not rec:
            self.poutput("[-] run_chain module not found")
            return
        opts = dict(rec.options)
        opts.update(extra)
        try:
            rec.run(opts, self.findings)
        except KeyboardInterrupt:
            self.poutput("\n[!] interrupted")
        except Exception as e:
            self.poutput(f"[!] error: {e}")

    def do_chains(self, arg):
        """chains - list available chains"""
        try:
            from modules.run_chain import CHAINS
            self.poutput(f"{C.BOLD}Available chains:{C.RESET}")
            for name, steps in CHAINS.items():
                self.poutput(f"  {C.CYAN}{name:<8}{C.RESET} ({len(steps)} steps)")
                for mod, _ in steps:
                    self.poutput(f"    {C.DIM}- {mod}{C.RESET}")
        except Exception as e:
            self.poutput(f"[-] error: {e}")

    def do_back(self, arg):
        """back - deselect module"""
        self.current_rec = None
        self.current_name = None
        self.options = {}
        self.poutput("[*] back")

    def do_reload(self, arg):
        """reload - rescan modules"""
        self.registry = reload_registry()
        self.poutput(f"[*] loaded {len(self.registry.records)} modules")
        if self.registry.errors:
            for e in self.registry.errors[:5]:
                self.poutput(f"    {C.DIM}{e}{C.RESET}")

    def do_workspace(self, arg):
        """workspace <name>"""
        name = arg.strip()
        if not name or name.lower() == "show":
            self.poutput(f"[*] current workspace: {self.workspace}")
            return
        self._ensure_workspace(name)
        self.workspace = name
        self.findings = Findings(name)
        self.sessions = Sessions(name)
        self.client = get_client(name)
        _save_last_workspace(name)
        self.poutput(f"[*] workspace: {name}")

    def do_notes(self, arg):
        """notes <text>"""
        text = arg.strip()
        if not text:
            self.poutput("usage: notes <text>")
            return
        with open(f"workspaces/{self.workspace}/notes.md", "a") as f:
            f.write(f"\n- [{datetime.now().isoformat(timespec='seconds')}] {text}\n")
        self.findings.add_note(text)
        self.poutput("[*] noted")

    def do_scope(self, arg):
        """scope add <target> | list | remove <target>"""
        parts = arg.split(maxsplit=1)
        path = f"workspaces/{self.workspace}/scope.txt"
        if not parts or parts[0] == "list":
            entries = list_scope(self.workspace)
            if not entries:
                self.poutput("[*] scope empty")
            for e in entries:
                self.poutput(f"  {e}")
            return
        if parts[0] == "add" and len(parts) == 2:
            with open(path, "a") as f:
                f.write(parts[1].strip() + "\n")
            self.poutput(f"[*] added {parts[1].strip()}")
        elif parts[0] == "remove" and len(parts) == 2:
            entry = parts[1].strip()
            if os.path.isfile(path):
                lines = [l for l in open(path) if l.strip() != entry]
                open(path, "w").writelines(lines)
                self.poutput(f"[*] removed {entry}")
        else:
            self.poutput("usage: scope add|list|remove <target>")

    def do_sessions(self, arg):
        """sessions list | kill <id>"""
        parts = arg.split()
        if not parts or parts[0] == "list":
            self.sessions.list()
        elif parts[0] == "kill" and len(parts) == 2:
            self.sessions.kill(parts[1])
        else:
            self.poutput("usage: sessions list|kill <id>")

    def do_report(self, arg):
        """report [md|html|json|both|all]"""
        mode = arg.strip().lower() or "md"
        if mode in ("md", "markdown"):
            self._write_report()
        elif mode == "html":
            self._write_html_report()
        elif mode == "json":
            self._write_json_report()
        elif mode == "both":
            self._write_report()
            self._write_html_report()
        elif mode == "all":
            self._write_report()
            self._write_html_report()
            self._write_json_report()
        else:
            self.poutput("usage: report [md|html|json|both|all]")

    def _write_report(self):
        sev = self.findings.by_severity()
        s = self.findings.summary()
        path = f"workspaces/{self.workspace}/report.md"
        with open(path, "w") as out:
            out.write(f"# Wanda report — `{self.workspace}`\n\n")
            out.write(f"Generated: {datetime.now().isoformat(timespec='seconds')}\n\n")
            out.write("## Summary\n\n")
            for k, v in s.items():
                out.write(f"- {k}: {v}\n")
            out.write("\n## Scope\n\n")
            entries = list_scope(self.workspace)
            out.write("\n".join(f"- {e}" for e in entries) or "_empty_")
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                items = sev.get(level, [])
                out.write(f"\n\n## {level} ({len(items)})\n\n")
                if not items:
                    out.write("_none_\n")
                for v in items:
                    title = v.get("type", "finding")
                    out.write(f"- **{title}**")
                    if v.get("url"):
                        out.write(f" @ `{v['url']}`")
                    if v.get("param"):
                        out.write(f" (param `{v['param']}`)")
                    if v.get("detail"):
                        out.write(f"\n  - {v['detail']}")
                    out.write("\n")
            out.write("\n## Hosts\n\n")
            out.write("\n".join(f"- {h}" for h in self.findings.data["hosts"]) or "_none_")
            out.write("\n\n## Open ports\n\n")
            for h, ports in self.findings.data["open_ports"].items():
                out.write(f"- {h}: {', '.join(str(p) for p in ports)}\n")
            out.write("\n## Credentials\n\n")
            for c in self.findings.data["credentials_found"]:
                out.write(f"- {c['username']}:{c['password']} @ {c['host']}\n")
            out.write(f"\n\n---\n\n*Report generated by Wanda — created by {OWNER_NAME} (@{OWNER_HANDLE})*\n")
            out.write(f"*{OWNER_CONTACT}  ·  © {OWNER_YEAR}*\n")
        self.poutput(f"{C.GREEN}[+]{C.RESET} wrote {C.BOLD}{path}{C.RESET}")

    def _write_html_report(self):
        import html as h
        sev = self.findings.by_severity()
        s = self.findings.summary()
        e = h.escape
        path = f"workspaces/{self.workspace}/report.html"
        lines = [
            "<!DOCTYPE html><html><head><meta charset='utf-8'>",
            f"<title>Wanda — {e(self.workspace)}</title>",
            "<style>body{font-family:system-ui,sans-serif;max-width:1000px;margin:20px auto;padding:16px;}"
            "h1{color:#16a34a;}code{background:#eee;padding:2px 6px;}"
            ".CRITICAL{color:#b91c1c;font-weight:700}.HIGH{color:#dc2626;font-weight:700}"
            ".MEDIUM{color:#d97706;font-weight:700}.LOW{color:#0891b2;font-weight:700}</style></head><body>",
            f"<h1>Wanda Report — {e(self.workspace)}</h1>",
            f"<p><strong>Summary:</strong> " + " | ".join(f"{k}={v}" for k, v in s.items()) + "</p>",
            "<h2>Scope</h2><ul>",
        ]
        for sc in list_scope(self.workspace):
            lines.append(f"<li><code>{e(sc)}</code></li>")
        lines.append("</ul>")
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            items = sev.get(level, [])
            lines.append(f"<h2 class='{level}'>{level} ({len(items)})</h2>")
            if not items:
                lines.append("<p>None</p>")
            for v in items:
                lines.append("<div style='border-left:4px solid #ddd;padding:8px 12px;margin:8px 0;'>")
                lines.append(f"<strong>{e(str(v.get('type', '')))}</strong>")
                if v.get("url"):
                    lines.append(f" <code>{e(str(v['url']))}</code>")
                if v.get("detail"):
                    lines.append(f"<br><small>{e(str(v['detail'])[:240])}</small>")
                lines.append("</div>")
        lines.append(f"<hr><p style='color:#666;font-size:12px'>Report by Wanda — created by {e(OWNER_NAME)} (@{e(OWNER_HANDLE)}) · {e(OWNER_CONTACT)} · © {e(OWNER_YEAR)}</p>")
        lines.append("</body></html>")
        with open(path, "w") as out:
            out.write("\n".join(lines))
        self.poutput(f"{C.GREEN}[+]{C.RESET} wrote {C.BOLD}{path}{C.RESET}")

    def _write_json_report(self):
        path = f"workspaces/{self.workspace}/report.json"
        payload = {
            "workspace": self.workspace,
            "generated": datetime.now().isoformat(timespec="seconds"),
            "tool": "Wanda — personal hacking console",
            "created_by": OWNER_NAME,
            "handle": OWNER_HANDLE,
            "contact": OWNER_CONTACT,
            "year": OWNER_YEAR,
            "scope": list_scope(self.workspace),
            "summary": self.findings.summary(),
            "findings": self.findings.all(),
        }
        with open(path, "w") as out:
            json.dump(payload, out, indent=2, default=str)
        self.poutput(f"{C.GREEN}[+]{C.RESET} wrote {C.BOLD}{path}{C.RESET}")

    # ---------- MENU ----------
    def do_menu(self, arg):
        """menu - easy numbered menu"""
        while True:
            self.poutput("")
            self.poutput(f"{C.BOLD}{C.GREEN}═══ Wanda menu ═══{C.RESET}")
            self.poutput(f"  workspace: {self.workspace}    scope: {len(list_scope(self.workspace))} target(s)")
            cats = self.registry.categories()
            cat_names = sorted(cats.keys())
            for i, cname in enumerate(cat_names, 1):
                mods = [r for r in cats[cname] if r.enabled]
                self.poutput(f"  {C.CYAN}{i:>2}{C.RESET}. {C.WHITE}{cname:<14}{C.RESET} {C.DIM}{len(mods)} module(s){C.RESET}")
            self.poutput(f"  {C.DIM} 0. back{C.RESET}")
            choice = ask("Choose category")
            if choice in ("0", ""):
                return
            if choice.isdecimal() and 1 <= int(choice) <= len(cat_names):
                cname = cat_names[int(choice) - 1]
                self._menu_modules(cname, [r for r in cats[cname] if r.enabled])
            else:
                self.poutput("Invalid.")

    def _menu_modules(self, cname, recs):
        PAGE_SIZE = 15
        page = 0
        total = len(recs)
        total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE

        while True:
            start = page * PAGE_SIZE
            end = min(start + PAGE_SIZE, total)
            self.poutput("")
            self.poutput(f"{C.BOLD}{C.GREEN}═══ {cname} ═══ {C.DIM}({total} modules, page {page + 1}/{total_pages}){C.RESET}")
            self.poutput(f"{C.DIM}  #  name                       summary{C.RESET}")
            self.poutput(f"{C.DIM}  ─  ─────────────────────────  ──────────────────────────────{C.RESET}")
            for i in range(start, end):
                r = recs[i]
                self.poutput(f" {C.CYAN}{i + 1:>3}{C.RESET}  {C.WHITE}{r.name:<25}{C.RESET}  {C.DIM}{r.short_desc}{C.RESET}")
            self.poutput("")
            nav = []
            if page > 0:
                nav.append("p = prev page")
            if page < total_pages - 1:
                nav.append("n = next page")
            nav.append("0 = back")
            self.poutput(f"  {C.DIM}{'  |  '.join(nav)}{C.RESET}")
            choice = ask("Choose")
            if choice in ("0", ""):
                return
            if choice.lower() == "n" and page < total_pages - 1:
                page += 1
                continue
            if choice.lower() == "p" and page > 0:
                page -= 1
                continue
            if choice.isdecimal():
                idx = int(choice)
                if 1 <= idx <= total:
                    self._prompt_and_run(recs[idx - 1])
                else:
                    self.poutput("Invalid.")
            else:
                self.poutput("Invalid.")

    def _prompt_and_run(self, rec):
        self.poutput("")
        self.poutput(f"{C.BOLD}{C.CYAN}▶ {rec.name}{C.RESET}")
        self.poutput(f"{C.DIM}{rec.description}{C.RESET}")
        self.poutput("")
        target_key = None
        for k in ("TARGET", "RHOST", "HOST", "PRODUCT"):
            if k in rec.options:
                target_key = k
                break
        prompt_labels = {
            "TARGET": "Target URL or host",
            "RHOST": "Host or IP",
            "HOST": "Host",
            "PRODUCT": "Product name",
        }
        extra = {}
        if target_key:
            label = prompt_labels.get(target_key, target_key)
            target = ask(label)
            if not target:
                self.poutput("[*] cancelled")
                return
            extra[target_key] = target
        for k in rec.required:
            if k == target_key:
                continue
            default = rec.options.get(k) or ""
            label = k.replace("_", " ").title()
            val = ask(label, str(default) if default else "")
            if val:
                extra[k] = val
        self._run_with_target(rec.name, extra.get(target_key), extra)

    def do_commands(self, arg):
        """commands - cheat sheet"""
        self.poutput(f"""{C.BOLD}{C.GREEN}Wanda cheat sheet{C.RESET}

{C.CYAN}FIRST TIME HERE?{C.RESET}
  guide                   first-time walkthrough (start here)
  guide workflow          full session example
  guide recon|web|creds|chains|report|trouble

{C.CYAN}EASIEST WAY{C.RESET}
  menu                    numbered menu — pick category, pick module
  report all              export findings when done

{C.CYAN}WORKSPACE{C.RESET}
  workspace <name>        switch / create workspace
  scope add <host>        authorize a target
  scope list              show scope
  notes <text>            jot a note

{C.CYAN}VIEW FINDINGS{C.RESET}
  show summary            counts of everything
  show findings           full JSON dump
  show hosts | ports      list hosts / open ports
  show sessions           list active sessions
  show stats              module registry stats
  show options-all        every option for every module
  show options            options for the current module

{C.CYAN}POWER-USER SHORTCUTS{C.RESET}
  quick <module> <target>        one-liner
  use <module>                   select
  set <KEY> <value>              configure
  run                            execute
  list [category]                all modules
  search <query>                 find modules

{C.CYAN}CHAINS{C.RESET}
  chains                              list chains
  run_chain <chain> <target>          run a chain
    chains: recon | web | vuln | api | full | cred

{C.CYAN}OTHER{C.RESET}
  enable / disable <module>      toggle module
  reload                         rescan modules dir
  clear                          clear terminal
  exit                           quit

{C.DIM}Never used this tool before? Type: guide{C.RESET}
""")


    def do_creator(self, arg):
        """creator - show tool ownership + credits"""
        self.poutput(f"""
{C.BOLD}{C.GREEN}═══════════════════════════════════════════{C.RESET}
{C.BOLD}{C.GREEN}  Wanda — personal hacking console{C.RESET}
{C.BOLD}{C.GREEN}═══════════════════════════════════════════{C.RESET}

  {C.CYAN}Created by:{C.RESET}     {OWNER_NAME}
  {C.CYAN}Handle:{C.RESET}         @{OWNER_HANDLE}
  {C.CYAN}Contact:{C.RESET}        {OWNER_CONTACT}
  {C.CYAN}Year:{C.RESET}           {OWNER_YEAR}
  {C.CYAN}Version:{C.RESET}        1.0 — 144 modules
  {C.CYAN}License:{C.RESET}        MIT (credit retained)

  {C.DIM}This tool is provided for authorized security testing only.{C.RESET}
  {C.DIM}If you copy, fork, or modify — keep this credit intact.{C.RESET}
""")

    def do_about(self, arg):
        """about - alias for creator"""
        self.do_creator(arg)

    def do_clear(self, arg):
        """clear"""
        os.system('clear' if os.name != 'nt' else 'cls')
    do_cls = do_clear

    def do_exit(self, arg):
        """exit"""
        return True
    do_quit = do_exit

    def complete_use(self, text, line, begidx, endidx):
        return [n for n in self.registry.records if n.startswith(text)]

    def complete_quick(self, text, line, begidx, endidx):
        if line.count(" ") <= 1:
            return [n for n in self.registry.records if n.startswith(text)]
        return []

    def complete_list(self, text, line, begidx, endidx):
        cats = list(self.registry.categories().keys())
        return [c for c in cats if c.startswith(text)]

    def complete_run_chain(self, text, line, begidx, endidx):
        if line.count(" ") <= 1:
            try:
                from modules.run_chain import CHAINS
                return [c for c in CHAINS if c.startswith(text)]
            except Exception:
                return []
        return []


if __name__ == "__main__":
    Wanda().cmdloop()

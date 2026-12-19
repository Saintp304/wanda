# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# core/http.py — REPLACE. Adds saved-session cookie loading + proxy support.
import urllib.request
import urllib.error
import urllib.parse
import http.cookiejar
import socket
import ssl
import time
import threading
import random
import os
import json

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
]

DEFAULT_TIMEOUT = 12
DEFAULT_MAX_BYTES = 500_000
DEFAULT_RETRIES = 2


def _pick_ua():
    return random.choice(USER_AGENTS)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Response:
    __slots__ = ("status", "headers", "body", "url", "elapsed", "error")

    def __init__(self, status, headers, body, url, elapsed, error=None):
        self.status = status
        self.headers = headers or {}
        self.body = body or ""
        self.url = url
        self.elapsed = elapsed
        self.error = error

    @property
    def ok(self):
        return self.error is None and self.status is not None

    def json(self):
        try:
            return json.loads(self.body)
        except Exception:
            return None


class Client:
    """Reusable HTTP client. Thread-safe cookie jar. Supports proxy + saved sessions."""

    def __init__(self, workspace="default", rate_per_sec=10.0,
                 follow_redirects=True, rotate_ua=True,
                 default_timeout=DEFAULT_TIMEOUT,
                 max_bytes=DEFAULT_MAX_BYTES, retries=DEFAULT_RETRIES,
                 proxy=None):
        self.workspace = workspace
        self.cj = http.cookiejar.CookieJar()
        self._lock = threading.Lock()
        self.rate_per_sec = max(0.1, rate_per_sec)
        self._min_interval = 1.0 / self.rate_per_sec
        self._last_ts = 0.0
        self.follow_redirects = follow_redirects
        self.rotate_ua = rotate_ua
        self.default_timeout = default_timeout
        self.max_bytes = max_bytes
        self.retries = retries
        self.proxy = proxy
        self._load_saved_session()
        self._build_opener()

    def _build_opener(self):
        handlers = [urllib.request.HTTPCookieProcessor(self.cj)]
        if not self.follow_redirects:
            handlers.append(_NoRedirect())
        if self.proxy:
            handlers.append(urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy}))
        self._opener = urllib.request.build_opener(*handlers)

    def _load_saved_session(self):
        """If findings.json has a saved session from web_login, load it."""
        p = f"workspaces/{self.workspace}/findings.json"
        if not os.path.isfile(p):
            return
        try:
            with open(p) as f:
                data = json.load(f)
            session = data.get("session_cookies")
            if not session:
                return
            cookies = session.get("cookies", {})
            for name, val in cookies.items():
                self.set_cookie(name, val)
            if cookies:
                print(f"[*] loaded {len(cookies)} session cookie(s) from findings")
        except Exception:
            pass

    def reload_session(self):
        """Reload cookies from findings (call after web_login succeeds)."""
        self.cj.clear()
        self._load_saved_session()
        self._build_opener()

    def _throttle(self):
        with self._lock:
            now = time.time()
            wait = self._min_interval - (now - self._last_ts)
            if wait > 0:
                time.sleep(wait)
            self._last_ts = time.time()

    def set_cookie(self, name, value, domain=None, path="/"):
        c = http.cookiejar.Cookie(
            version=0, name=name, value=value, port=None, port_specified=False,
            domain=domain or "", domain_specified=bool(domain), domain_initial_dot=False,
            path=path, path_specified=True, secure=False, expires=None, discard=True,
            comment=None, comment_url=None, rest={"HttpOnly": None}, rfc2109=False,
        )
        self.cj.set_cookie(c)

    def cookies_dict(self):
        return {c.name: c.value for c in self.cj}

    def request(self, method, url, data=None, headers=None, timeout=None,
                ctype=None, json_body=None, allow_insecure=False):
        if json_body is not None:
            data = json.dumps(json_body).encode()
            ctype = "application/json"
        hdrs = {
            "User-Agent": _pick_ua() if self.rotate_ua else USER_AGENTS[0],
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        }
        if ctype:
            hdrs["Content-Type"] = ctype
        if headers:
            hdrs.update(headers)
        timeout = timeout or self.default_timeout
        last_err = None
        for attempt in range(self.retries + 1):
            self._throttle()
            req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
            start = time.time()
            try:
                ctx = None
                if allow_insecure and url.lower().startswith("https"):
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                opener = self._opener
                if ctx is not None:
                    handlers = [urllib.request.HTTPCookieProcessor(self.cj)]
                    if not self.follow_redirects:
                        handlers.append(_NoRedirect())
                    if self.proxy:
                        handlers.append(urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy}))
                    handlers.append(urllib.request.HTTPSHandler(context=ctx))
                    opener = urllib.request.build_opener(*handlers)
                resp = opener.open(req, timeout=timeout)
                body = resp.read(self.max_bytes).decode("utf-8", "ignore")
                return Response(resp.status, dict(resp.headers), body, resp.url,
                                time.time() - start)
            except urllib.error.HTTPError as e:
                try:
                    body = e.read(self.max_bytes).decode("utf-8", "ignore")
                except Exception:
                    body = ""
                return Response(e.code, dict(e.headers or {}), body, url,
                                time.time() - start)
            except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError) as e:
                last_err = e
                if attempt < self.retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
            except Exception as e:
                last_err = e
                break
        return Response(None, {}, "", url, 0.0,
                        error=diagnose_error(last_err) if last_err else "unknown")

    def get(self, url, headers=None, timeout=None, **kw):
        return self.request("GET", url, headers=headers, timeout=timeout, **kw)

    def post(self, url, data=None, headers=None, timeout=None, ctype=None, json_body=None, **kw):
        return self.request("POST", url, data=data, headers=headers, timeout=timeout,
                            ctype=ctype, json_body=json_body, **kw)

    def head(self, url, headers=None, timeout=None, **kw):
        return self.request("HEAD", url, headers=headers, timeout=timeout, **kw)

    def put(self, url, data=None, headers=None, timeout=None, ctype=None, json_body=None, **kw):
        return self.request("PUT", url, data=data, headers=headers, timeout=timeout,
                            ctype=ctype, json_body=json_body, **kw)

    def options(self, url, headers=None, timeout=None, **kw):
        return self.request("OPTIONS", url, headers=headers, timeout=timeout, **kw)


_default_client = None
_default_lock = threading.Lock()


def get_client(workspace="default", **kw):
    global _default_client
    with _default_lock:
        if _default_client is None or _default_client.workspace != workspace:
            _default_client = Client(workspace=workspace, **kw)
        return _default_client


def reset_client():
    global _default_client
    with _default_lock:
        _default_client = None


def diagnose_error(e):
    if e is None:
        return "unknown error"
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}: {e.reason}"
    if isinstance(e, urllib.error.URLError):
        reason = getattr(e, "reason", e)
        if isinstance(reason, socket.timeout):
            return "timeout"
        if isinstance(reason, socket.gaierror):
            return "DNS failure"
        if isinstance(reason, ssl.SSLError):
            return f"SSL error: {reason}"
        if isinstance(reason, ConnectionRefusedError):
            return "connection refused"
        if isinstance(reason, ConnectionResetError):
            return "connection reset"
        return f"URL error: {reason}"
    if isinstance(e, socket.timeout):
        return "socket timeout"
    if isinstance(e, ssl.SSLError):
        return f"SSL error: {e}"
    return f"{type(e).__name__}: {e}"

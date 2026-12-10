"""CyberShield request firewall middleware for the ULTIMA Flask service.

Conservative application-layer controls. This is not a CDN/edge WAF and does not
replace Cloudflare, TLS termination, dependency patching, or upstream rate limits.
"""
import logging
import os
import re
import time
from collections import defaultdict, deque\nfrom urllib.parse import unquote

log = logging.getLogger("cybershield.waf")
_ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
_BAD_PATH = re.compile(r"(%00|%0d|%0a|%2e%2e)", re.I)
_BAD_QUERY = [
    re.compile(r"(?i)(?:union\s+all\s+select|union\s+select)"),
    re.compile(r"(?i)(?:<\s*script\b|javascript\s*:)"),
    re.compile(r"(?i)(?:/etc/passwd|\.\./\.\./)"),
    re.compile(r"(?i)(?:sleep\s*\(\s*\d+\s*\)|benchmark\s*\()"),
]
_BURST = defaultdict(deque)

class CyberShieldWAF:
    """Small WSGI middleware: request normalization, high-confidence signatures,
    basic per-IP burst guard and security response headers.
    """
    def __init__(self, app, enabled=None):
        self.app = app
        self.enabled = (os.getenv("CYBER_SHIELD_WAF_ENABLED", "true").lower() == "true") if enabled is None else enabled
        self.burst = int(os.getenv("CYBER_SHIELD_WAF_BURST", "180"))
        self.window = int(os.getenv("CYBER_SHIELD_WAF_WINDOW_SECONDS", "60"))

    def _blocked(self, environ):
        method = (environ.get("REQUEST_METHOD") or "GET").upper()
        path = environ.get("PATH_INFO", "") or ""
        query = unquote(environ.get("QUERY_STRING", "") or "")
        if method not in _ALLOWED_METHODS:
            return "CS-METHOD"
        if len(path) > 2048 or len(query) > 8192:
            return "CS-REQUEST-SIZE"
        if "\x00" in path or "\r" in path or "\n" in path or "../" in path or "..\\" in path or _BAD_PATH.search(path):
            return "CS-PATH-TRAVERSAL"
        for pattern in _BAD_QUERY:
            if pattern.search(query):
                return "CS-INJECTION-SIGNATURE"
        length = environ.get("CONTENT_LENGTH", "")
        try:
            if length and int(length) > 2 * 1024 * 1024:
                return "CS-BODY-SIZE"
        except (TypeError, ValueError):
            return "CS-CONTENT-LENGTH"
        now = time.monotonic()
        ip = environ.get("REMOTE_ADDR", "unknown")
        q = _BURST[ip]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.burst:
            return "CS-BURST-LIMIT"
        q.append(now)
        return None

    def __call__(self, environ, start_response):
        if self.enabled:
            rule = self._blocked(environ)
            if rule:
                # Avoid logging query strings, request bodies, cookies or credentials.
                log.warning("blocked rule=%s method=%s path=%s remote=%s",
                            rule, environ.get("REQUEST_METHOD"), environ.get("PATH_INFO"), environ.get("REMOTE_ADDR"))
                body = b'{"error":"Request blocked by CyberShield","rule":"%s"}' % rule.encode("ascii")
                start_response("403 Forbidden", [
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ])
                return [body]

        def secured_start(status, headers, exc_info=None):
            names = {name.lower() for name, _ in headers}
            additions = [
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "SAMEORIGIN"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
            ]
            if environ.get("wsgi.url_scheme") == "https":
                additions.append(("Strict-Transport-Security", "max-age=31536000; includeSubDomains"))
            for name, value in additions:
                if name.lower() not in names:
                    headers.append((name, value))
            return start_response(status, headers, exc_info)
        return self.app(environ, secured_start)

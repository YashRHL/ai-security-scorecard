"""HTTP security header scanner connector."""

from __future__ import annotations

import ssl
from urllib.parse import urlparse

import httpx

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request


def _tls_version(url: str) -> str | None:
    """Detect TLS version using stdlib ssl."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    if parsed.scheme != "https":
        return None
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(
            __import__("socket").create_connection((host, port), timeout=10),
            server_hostname=host,
        ) as sock:
            return sock.version()
    except Exception:
        return None


def _analyse_hsts(headers: httpx.Headers) -> str:
    val = headers.get("strict-transport-security", "")
    if not val:
        return "none"
    return "present_preload" if "preload" in val.lower() else "present"


def _analyse_csp(headers: httpx.Headers) -> str:
    val = headers.get("content-security-policy", "")
    if not val:
        return "none"
    if "unsafe-inline" in val or "unsafe-eval" in val or "*" in val:
        return "permissive"
    return "strict"


def _analyse_security_headers(headers: httpx.Headers) -> str:
    checks = [
        "x-frame-options" in headers,
        "x-content-type-options" in headers,
        "referrer-policy" in headers,
    ]
    if all(checks):
        return "all"
    if any(checks):
        return "some"
    return "none"


def _analyse_cookies(headers: httpx.Headers) -> str:
    cookies = headers.get_list("set-cookie")
    if not cookies:
        return "none"
    flags = {"secure": True, "httponly": True, "samesite": True}
    for cookie in cookies:
        lower = cookie.lower()
        if "secure" not in lower:
            flags["secure"] = False
        if "httponly" not in lower:
            flags["httponly"] = False
        if "samesite" not in lower:
            flags["samesite"] = False
    if all(flags.values()):
        return "all"
    if any(flags.values()):
        return "partial"
    return "none"


def _analyse_cors(headers: httpx.Headers) -> str:
    val = headers.get("access-control-allow-origin", "")
    if not val:
        return "restrictive"
    if val.strip() == "*":
        return "wildcard"
    return "permissive"


class HttpScannerConnector(BaseConnector):
    """Scan a URL for HTTP security headers and TLS configuration."""

    async def scan_headers(self, url: str) -> dict:
        tls = _tls_version(url)

        try:
            resp = await request(self._client, "GET", url)
        except Exception:
            return {
                "tls_version": tls,
                "hsts": "none",
                "csp": "none",
                "security_headers": "none",
                "cookie_flags": "none",
                "cors": "restrictive",
                "server_disclosed": False,
                "security_txt": False,
                "permissions_policy": False,
            }

        h = resp.headers

        # Check for security.txt
        security_txt = False
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        try:
            txt_resp = await request(
                self._client, "GET",
                f"{origin}/.well-known/security.txt",
            )
            security_txt = txt_resp.status_code == 200 and len(txt_resp.text) > 10
        except Exception:
            pass

        return {
            "tls_version": tls,
            "hsts": _analyse_hsts(h),
            "csp": _analyse_csp(h),
            "security_headers": _analyse_security_headers(h),
            "cookie_flags": _analyse_cookies(h),
            "cors": _analyse_cors(h),
            "server_disclosed": "server" in h,
            "security_txt": security_txt,
            "permissions_policy": "permissions-policy" in h,
        }

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        return await self.scan_headers(identifier)

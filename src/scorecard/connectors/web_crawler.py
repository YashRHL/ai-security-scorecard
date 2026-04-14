"""Web crawler for discovering policy and security pages."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_MIN_POLICY_LEN = 500

_PRIVACY_PATHS = ("/privacy", "/privacy-policy", "/legal/privacy")
_SECURITY_PATHS = ("/security", "/trust", "/trust-center", "/.well-known/security.txt")
_TERMS_PATHS = ("/terms", "/tos", "/legal/terms")

_PRIVACY_RE = re.compile(r"privacy", re.IGNORECASE)


class _TextExtractor(HTMLParser):
    """Simple HTML tag stripper."""

    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []
        self._skip = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "noscript"):
            self._skip = True

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript"):
            self._skip = False

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self._parts.append(data)

    def get_text(self) -> str:
        return " ".join(self._parts)


def extract_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    return parser.get_text()


class _LinkExtractor(HTMLParser):
    """Extract href links from HTML."""

    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.links: list[str] = []
        self._base = base_url

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            for name, val in attrs:
                if name == "href" and val:
                    self.links.append(urljoin(self._base, val))


def find_links(html: str, base_url: str) -> list[str]:
    parser = _LinkExtractor(base_url)
    parser.feed(html)
    return parser.links


class WebCrawlerConnector(BaseConnector):
    """Discover and retrieve policy / security pages from a website."""

    @staticmethod
    def _get_origins(base_url: str) -> list[str]:
        parsed = urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        origins = [origin]
        parts = (parsed.hostname or "").split(".")
        # Parent domain: strip first subdomain (e.g. firefly.adobe.com → adobe.com)
        if len(parts) > 2:
            parent = ".".join(parts[-2:])
            parent_origin = f"{parsed.scheme}://{parent}"
            if parent_origin != origin:
                origins.append(parent_origin)
                origins.append(f"{parsed.scheme}://www.{parent}")
        return origins

    async def _try_paths(self, base_url: str, paths: tuple[str, ...]) -> str | None:
        for origin in self._get_origins(base_url):
            for path in paths:
                url = f"{origin}{path}"
                try:
                    resp = await self._client.get(url, timeout=15.0, follow_redirects=True)
                    if resp.status_code == 200 and len(resp.text) > _MIN_POLICY_LEN:
                        text = extract_text(resp.text)
                        if len(text) >= _MIN_POLICY_LEN:
                            return text
                except Exception:
                    continue
        return None

    async def find_privacy_policy(self, url: str) -> str | None:
        result = await self._try_paths(url, _PRIVACY_PATHS)
        if result:
            return result
        # Crawl homepage for privacy links.
        for origin in self._get_origins(url):
            try:
                resp = await self._client.get(origin, timeout=15.0, follow_redirects=True)
                if resp.status_code != 200:
                    continue
                links = find_links(resp.text, origin)
                for link in links:
                    if _PRIVACY_RE.search(link):
                        try:
                            r2 = await self._client.get(link, timeout=15.0, follow_redirects=True)
                            if r2.status_code == 200:
                                text = extract_text(r2.text)
                                if len(text) >= _MIN_POLICY_LEN:
                                    return text
                        except Exception:
                            continue
            except Exception:
                continue
        return None

    async def find_security_page(self, url: str) -> str | None:
        return await self._try_paths(url, _SECURITY_PATHS)

    async def find_terms(self, url: str) -> str | None:
        return await self._try_paths(url, _TERMS_PATHS)

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        privacy = await self.find_privacy_policy(identifier)
        security = await self.find_security_page(identifier)
        terms = await self.find_terms(identifier)
        return {
            "privacy_policy": privacy,
            "security_page": security,
            "terms": terms,
        }

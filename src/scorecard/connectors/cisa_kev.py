"""CISA Known Exploited Vulnerabilities (KEV) connector."""

from __future__ import annotations

import time

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_TTL_SECONDS = 6 * 60 * 60  # 6 hours


class CISAKEVConnector(BaseConnector):
    """Check CVEs against the CISA KEV catalogue with caching."""

    def __init__(self, client: object) -> None:  # type: ignore[override]
        super().__init__(client)  # type: ignore[arg-type]
        self._cache: set[str] = set()
        self._last_fetch: float = 0.0

    async def _ensure_loaded(self) -> None:
        now = time.monotonic()
        if self._cache and (now - self._last_fetch) < _TTL_SECONDS:
            return
        resp = await request(self._client, "GET", _URL)
        data = resp.json()
        self._cache = {
            v["cveID"] for v in data.get("vulnerabilities", [])
        }
        self._last_fetch = now

    async def is_on_kev(self, cve_id: str) -> bool:
        await self._ensure_loaded()
        return cve_id.upper() in self._cache

    async def check_multiple(self, cve_ids: list[str]) -> dict[str, bool]:
        await self._ensure_loaded()
        return {cve: cve.upper() in self._cache for cve in cve_ids}

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        result = await self.is_on_kev(identifier)
        return {"cve_id": identifier, "on_kev": result}

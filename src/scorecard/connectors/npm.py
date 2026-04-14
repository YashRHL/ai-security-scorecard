"""npm registry connector."""

from __future__ import annotations

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_BASE = "https://registry.npmjs.org"


class NpmConnector(BaseConnector):
    """Thin wrapper around the npm registry API."""

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        resp = await request(self._client, "GET", f"{_BASE}/{identifier}")
        return resp.json()

    async def get_latest(self, package: str) -> dict:
        resp = await request(self._client, "GET", f"{_BASE}/{package}/latest")
        return resp.json()

    async def get_weekly_downloads(self, package: str) -> dict:
        resp = await request(
            self._client, "GET",
            f"https://api.npmjs.org/downloads/point/last-week/{package}",
        )
        return resp.json()

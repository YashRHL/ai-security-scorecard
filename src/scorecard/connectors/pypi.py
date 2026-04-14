"""PyPI JSON API connector."""

from __future__ import annotations

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_BASE = "https://pypi.org/pypi"


class PyPIConnector(BaseConnector):
    """Thin wrapper around the PyPI JSON API."""

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        resp = await request(self._client, "GET", f"{_BASE}/{identifier}/json")
        return resp.json()

    async def get_version(self, package: str, version: str) -> dict:
        resp = await request(
            self._client, "GET", f"{_BASE}/{package}/{version}/json",
        )
        return resp.json()

    async def get_recent_downloads(self, package: str) -> dict:
        resp = await request(
            self._client, "GET",
            f"https://pypistats.org/api/packages/{package}/recent",
        )
        return resp.json()

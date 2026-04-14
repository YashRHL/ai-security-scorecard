"""OSV.dev vulnerability database connector."""

from __future__ import annotations

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_URL = "https://api.osv.dev/v1/query"


class OSVConnector(BaseConnector):
    """Query the OSV.dev vulnerability database."""

    async def query(
        self,
        name: str,
        ecosystem: str,
        version: str | None = None,
    ) -> dict:
        payload: dict = {"package": {"name": name, "ecosystem": ecosystem}}
        if version:
            payload["version"] = version
        resp = await request(self._client, "POST", _URL, json=payload)
        return resp.json()

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        ecosystem = str(kwargs.get("ecosystem", "PyPI"))
        version = kwargs.get("version")
        return await self.query(
            identifier, ecosystem, str(version) if version else None,
        )

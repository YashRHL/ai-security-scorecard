"""MCP Registry connector."""

from __future__ import annotations

import logging
from urllib.parse import quote

import httpx

from scorecard.connectors.base import BaseConnector

logger = logging.getLogger(__name__)

_BASE = "https://registry.modelcontextprotocol.io"


class MCPRegistryConnector(BaseConnector):
    """Query the Model Context Protocol server registry."""

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        encoded = quote(identifier, safe="")

        # Try versioned endpoint first
        try:
            resp = await self._client.get(
                f"{_BASE}/v0/servers/{encoded}/versions",
                timeout=15.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                servers = data.get("servers", [])
                if servers:
                    entry = servers[0]
                    server_obj = entry.get("server", entry)
                    meta = entry.get("_meta", {})
                    return {**server_obj, "_meta": meta}
        except Exception:
            logger.debug("Versions endpoint failed for %s", identifier, exc_info=True)

        # Fallback: search the listing
        try:
            resp = await self._client.get(
                f"{_BASE}/v0/servers",
                params={"limit": 500},
                timeout=30.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                servers = data.get("servers", []) if isinstance(data, dict) else data
                for entry in servers:
                    srv = entry.get("server", entry) if isinstance(entry, dict) else {}
                    name = srv.get("name", "")
                    if name == identifier:
                        meta = entry.get("_meta", {})
                        return {**srv, "_meta": meta}
        except Exception:
            logger.debug("Listing endpoint failed", exc_info=True)

        raise ValueError(f"MCP server not found: {identifier}")

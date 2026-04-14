"""deps.dev API (v3alpha) connector."""

from __future__ import annotations

from urllib.parse import quote

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_BASE = "https://api.deps.dev/v3alpha"


class DepsDevConnector(BaseConnector):
    """Thin wrapper around the deps.dev API."""

    async def get_project(self, github_url: str) -> dict:
        project_id = github_url.removeprefix("https://")
        encoded = quote(project_id, safe="")
        resp = await request(
            self._client, "GET", f"{_BASE}/projects/{encoded}",
        )
        return resp.json()

    async def get_version(self, system: str, package: str, version: str) -> dict:
        pkg = quote(package, safe="")
        resp = await request(
            self._client, "GET",
            f"{_BASE}/systems/{system}/packages/{pkg}/versions/{version}",
        )
        return resp.json()

    async def get_dependencies(self, system: str, package: str, version: str) -> dict:
        pkg = quote(package, safe="")
        resp = await request(
            self._client, "GET",
            f"{_BASE}/systems/{system}/packages/{pkg}/versions/{version}:dependencies",
        )
        return resp.json()

    async def get_capabilities(self, system: str, package: str, version: str) -> dict:
        pkg = quote(package, safe="")
        resp = await request(
            self._client, "GET",
            f"{_BASE}/systems/{system}/packages/{pkg}/versions/{version}:capabilities",
        )
        return resp.json()

    async def get_similar_packages(self, system: str, package: str) -> dict:
        pkg = quote(package, safe="")
        resp = await request(
            self._client, "GET",
            f"{_BASE}/systems/{system}/packages/{pkg}:similarlyNamedPackages",
        )
        return resp.json()

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        return await self.get_project(identifier)

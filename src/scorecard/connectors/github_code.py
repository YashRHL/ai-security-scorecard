"""GitHub Code Search connector."""

from __future__ import annotations

import asyncio
import base64
import os

import httpx

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_API = "https://api.github.com"

_MANIFEST_FILES = (
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "Pipfile",
    "go.mod",
    "Cargo.toml",
    "setup.py",
)


class GitHubCodeConnector(BaseConnector):
    """GitHub Code Search and file-level operations."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        super().__init__(client)
        self._search_count = 0
        self._lock = asyncio.Lock()

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
        token = os.getenv("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def search_code(
        self, owner: str, repo: str, query: str, *, per_page: int = 5,
    ) -> dict:
        async with self._lock:
            self._search_count += 1
        try:
            resp = await request(
                self._client, "GET", f"{_API}/search/code",
                headers=self._headers(),
                params={"q": f"{query}+repo:{owner}/{repo}", "per_page": per_page},
            )
            return resp.json()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (403, 422):
                return {"total_count": 0, "items": []}
            raise

    async def check_file_exists(self, owner: str, repo: str, path: str) -> bool:
        try:
            await request(
                self._client, "GET",
                f"{_API}/repos/{owner}/{repo}/contents/{path}",
                headers=self._headers(),
            )
            return True
        except Exception:
            return False

    async def get_file_content(self, owner: str, repo: str, path: str) -> str | None:
        try:
            resp = await request(
                self._client, "GET",
                f"{_API}/repos/{owner}/{repo}/contents/{path}",
                headers=self._headers(),
            )
            data = resp.json()
            if isinstance(data, dict) and data.get("content"):
                return base64.b64decode(data["content"]).decode()
            return None
        except Exception:
            return None

    async def get_dependency_files(self, owner: str, repo: str) -> dict[str, bool]:
        results: dict[str, bool] = {}
        checks = [self.check_file_exists(owner, repo, f) for f in _MANIFEST_FILES]
        found = await asyncio.gather(*checks)
        for name, exists in zip(_MANIFEST_FILES, found):
            results[name] = exists
        return results

    async def get_workflow_files(self, owner: str, repo: str) -> list[dict]:
        try:
            resp = await request(
                self._client, "GET",
                f"{_API}/repos/{owner}/{repo}/contents/.github/workflows",
                headers=self._headers(),
            )
            data = resp.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    async def check_sbom(self, owner: str, repo: str) -> bool:
        try:
            await request(
                self._client, "GET",
                f"{_API}/repos/{owner}/{repo}/dependency-graph/sbom",
                headers=self._headers(),
            )
            return True
        except Exception:
            return False

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        owner, repo = identifier.strip("/").split("/", 1)
        return await self.search_code(owner, repo, str(kwargs.get("query", "")))

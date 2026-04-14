"""GitHub REST API connector."""

from __future__ import annotations

import os
import re

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_API = "https://api.github.com"
_GITHUB_RE = re.compile(r"github\.com/([^/]+)/([^/?#]+)")


def parse_github_url(url: str) -> tuple[str, str]:
    """Extract (owner, repo) from a GitHub URL."""
    m = _GITHUB_RE.search(url)
    if not m:
        raise ValueError(f"Cannot parse GitHub URL: {url}")
    return m.group(1), m.group(2).removesuffix(".git")


class GitHubConnector(BaseConnector):
    """Thin wrapper around the GitHub REST API."""

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
        token = os.getenv("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def get_repo(self, owner: str, repo: str) -> dict:
        resp = await request(
            self._client, "GET", f"{_API}/repos/{owner}/{repo}",
            headers=self._headers(),
        )
        return resp.json()

    async def get_community_profile(self, owner: str, repo: str) -> dict:
        resp = await request(
            self._client, "GET", f"{_API}/repos/{owner}/{repo}/community/profile",
            headers=self._headers(),
        )
        return resp.json()

    async def get_contributors(self, owner: str, repo: str, per_page: int = 30) -> list:
        resp = await request(
            self._client, "GET", f"{_API}/repos/{owner}/{repo}/contributors",
            headers=self._headers(),
            params={"per_page": per_page},
        )
        return resp.json()

    async def get_releases(self, owner: str, repo: str, per_page: int = 10) -> list:
        resp = await request(
            self._client, "GET", f"{_API}/repos/{owner}/{repo}/releases",
            headers=self._headers(),
            params={"per_page": per_page},
        )
        return resp.json()

    async def get_commits(self, owner: str, repo: str, per_page: int = 30) -> list:
        resp = await request(
            self._client, "GET", f"{_API}/repos/{owner}/{repo}/commits",
            headers=self._headers(),
            params={"per_page": per_page},
        )
        return resp.json()

    async def get_file_content(self, owner: str, repo: str, path: str) -> str | None:
        headers = self._headers()
        headers["Accept"] = "application/vnd.github.raw+json"
        try:
            resp = await request(
                self._client, "GET", f"{_API}/repos/{owner}/{repo}/contents/{path}",
                headers=headers,
            )
            return resp.text
        except Exception:
            return None

    async def get_tree(self, owner: str, repo: str) -> dict | None:
        try:
            resp = await request(
                self._client, "GET",
                f"{_API}/repos/{owner}/{repo}/git/trees/HEAD",
                headers=self._headers(),
                params={"recursive": "1"},
            )
            return resp.json()
        except Exception:
            return None

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        owner, repo = parse_github_url(identifier) if "/" not in identifier.lstrip("/") else identifier.strip("/").split("/", 1)
        return await self.get_repo(owner, repo)

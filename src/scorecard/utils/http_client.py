"""Shared async HTTP client with connection pooling and retries."""

from __future__ import annotations

import os
from typing import Any

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

_DEFAULT_TIMEOUT = 30.0
_USER_AGENT = "ai-security-scorecard/2.0"


def create_client(timeout: float = _DEFAULT_TIMEOUT, **kwargs: Any) -> httpx.AsyncClient:
    headers: dict[str, str] = {"User-Agent": _USER_AGENT}
    gh_token = os.getenv("GITHUB_TOKEN")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        headers=headers,
        follow_redirects=True,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        **kwargs,
    )


@retry(
    retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    reraise=True,
)
async def request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json: Any | None = None,
    params: dict[str, Any] | None = None,
) -> httpx.Response:
    resp = await client.request(method, url, headers=headers, json=json, params=params)
    resp.raise_for_status()
    return resp

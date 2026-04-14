"""Abstract base class for all API connectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

import httpx


class BaseConnector(ABC):
    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    @abstractmethod
    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        ...

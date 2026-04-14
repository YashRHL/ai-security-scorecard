"""OpenRouter API connector."""

from __future__ import annotations

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_URL = "https://openrouter.ai/api/v1/models"


class OpenRouterConnector(BaseConnector):
    """Query the OpenRouter model catalogue."""

    def __init__(self, client: object) -> None:  # type: ignore[override]
        super().__init__(client)  # type: ignore[arg-type]
        self._models_cache: list[dict] | None = None

    async def get_models(self) -> list[dict]:
        if self._models_cache is not None:
            return self._models_cache
        resp = await request(self._client, "GET", _URL)
        data = resp.json()
        self._models_cache = data.get("data", [])
        return self._models_cache

    async def get_model(self, model_id: str) -> dict | None:
        models = await self.get_models()
        # Exact match first.
        for m in models:
            if m.get("id") == model_id:
                return m
        # Fuzzy: check if model_id appears anywhere in the id string.
        model_lower = model_id.lower()
        for m in models:
            if model_lower in m.get("id", "").lower():
                return m
        return None

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        result = await self.get_model(identifier)
        return result or {}

"""HuggingFace Hub API connector."""

from __future__ import annotations

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_API = "https://huggingface.co/api/models"

_CARD_KEYS = (
    "license",
    "datasets",
    "base_model",
    "co2_eq_emissions",
    "model-index",
    "eval_results",
    "tags",
    "extra_gated_eu_disallowed",
)


class HuggingFaceConnector(BaseConnector):
    """Thin wrapper around the HuggingFace Hub models API."""

    async def get_model(self, model_id: str) -> dict:
        resp = await request(self._client, "GET", f"{_API}/{model_id}")
        return resp.json()

    @staticmethod
    def get_model_card(model_data: dict) -> dict:
        card = model_data.get("cardData", {}) or {}
        return {k: card.get(k) for k in _CARD_KEYS}

    @staticmethod
    def get_model_files(model_data: dict) -> list[str]:
        siblings = model_data.get("siblings", [])
        return [s.get("rfilename", "") for s in siblings if s.get("rfilename")]

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        return await self.get_model(identifier)

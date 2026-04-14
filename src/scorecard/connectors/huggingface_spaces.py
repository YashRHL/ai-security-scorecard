"""HuggingFace Spaces API connector."""

from __future__ import annotations

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_API = "https://huggingface.co/api/spaces"

_SPACE_KEYS = (
    "id", "author", "sdk", "tags", "likes", "lastModified",
    "runtime", "models", "datasets", "cardData", "private", "disabled",
)


class HuggingFaceSpacesConnector(BaseConnector):
    """Query the HuggingFace Spaces API."""

    async def get_space(self, space_id: str) -> dict | None:
        try:
            resp = await request(self._client, "GET", f"{_API}/{space_id}")
            data = resp.json()
            return {k: data.get(k) for k in _SPACE_KEYS}
        except Exception:
            return None

    @staticmethod
    def is_hf_space(identifier: str) -> bool:
        return (
            "huggingface.co/spaces/" in identifier
            or identifier.startswith("spaces/")
        )

    @staticmethod
    def extract_space_id(identifier: str) -> str:
        if "huggingface.co/spaces/" in identifier:
            return identifier.split("huggingface.co/spaces/")[-1].strip("/")
        if identifier.startswith("spaces/"):
            return identifier.removeprefix("spaces/").strip("/")
        return identifier

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        space_id = self.extract_space_id(identifier)
        result = await self.get_space(space_id)
        return result or {}

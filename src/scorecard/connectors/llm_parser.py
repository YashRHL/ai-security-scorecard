"""LLM-based document parser via OpenRouter."""

from __future__ import annotations

import json
import os
import re

from scorecard.connectors.base import BaseConnector
from scorecard.utils.http_client import request

_URL = "https://openrouter.ai/api/v1/chat/completions"
_MAX_CHARS = 30_000
_MIN_CHARS = 200

_PRIVACY_KEYS = (
    "data_retention_days",
    "trains_on_user_data",
    "third_party_sharing",
    "data_deletion",
    "opt_out_mechanism",
    "breach_notification",
    "encryption_mentioned",
    "gdpr_mentioned",
    "ccpa_mentioned",
    "ai_model_use_explained",
    "broad_liability_disclaimer",
    "compliance_mentioned",
    "privacy_policy_quality",
)

_SECURITY_KEYS = (
    "soc2",
    "iso_27001",
    "iso_42001",
    "bug_bounty",
    "security_whitepaper",
    "incident_response_documented",
    "mfa_support",
    "sso_support",
    "encryption_at_rest",
    "dpa_available",
    "model_card",
    "bias_documentation",
    "content_filtering",
    "guardrails",
    "rate_limiting",
    "hallucination_mitigation",
)

_JSON_BLOCK_RE = re.compile(r"```json\s*(.*?)\s*```", re.DOTALL)


def _extract_json(text: str) -> dict | None:
    m = _JSON_BLOCK_RE.search(text)
    raw = m.group(1) if m else text
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None


class LLMParserConnector(BaseConnector):
    """Parse policy documents using an LLM via OpenRouter."""

    def _headers(self) -> dict[str, str]:
        api_key = os.getenv("OPENROUTER_API_KEY", "")
        return {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

    def _model(self) -> str:
        return os.getenv("SCORECARD_LLM_MODEL", "google/gemini-2.5-flash")

    async def _call(self, system_prompt: str, text: str) -> dict | None:
        api_key = os.getenv("OPENROUTER_API_KEY")
        if not api_key:
            return None
        truncated = text[:_MAX_CHARS]
        payload = {
            "model": self._model(),
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": truncated},
            ],
            "temperature": 0.0,
        }
        resp = await request(
            self._client, "POST", _URL,
            headers=self._headers(),
            json=payload,
        )
        data = resp.json()
        content = (
            data.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
        )
        return _extract_json(content)

    async def parse_privacy_policy(self, text: str | None) -> dict | None:
        if not text or len(text) < _MIN_CHARS:
            return None
        prompt = (
            "Analyse the following privacy policy text and return a JSON object "
            "with these keys: "
            + ", ".join(_PRIVACY_KEYS)
            + ". Use true/false for booleans, integer for data_retention_days "
            "(null if unknown). "
            "ai_model_use_explained: true if the policy explains what AI models are used and how. "
            "broad_liability_disclaimer: true if there are extensive liability limitations. "
            "compliance_mentioned: true if any regulatory compliance (SOC2, ISO, HIPAA, etc.) is mentioned. "
            "privacy_policy_quality: 'clear' if detailed and specific, 'vague' if generic/boilerplate, 'missing' if absent. "
            "Return ONLY valid JSON."
        )
        return await self._call(prompt, text)

    async def parse_security_page(self, text: str | None) -> dict | None:
        if not text or len(text) < _MIN_CHARS:
            return None
        prompt = (
            "Analyse the following security/trust page text and return a JSON "
            "object with these boolean keys: "
            + ", ".join(_SECURITY_KEYS)
            + ". Use true/false. Return ONLY valid JSON."
        )
        return await self._call(prompt, text)

    async def fetch(self, identifier: str, **kwargs: object) -> dict:
        kind = str(kwargs.get("kind", "privacy"))
        if kind == "security":
            result = await self.parse_security_page(identifier)
        else:
            result = await self.parse_privacy_policy(identifier)
        return result or {}

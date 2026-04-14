from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Evidence(BaseModel):
    parameter_id: str
    raw_value: Any
    source: str
    source_confidence_tier: int = Field(ge=1, le=3)
    collected_at: datetime = Field(default_factory=datetime.utcnow)
    raw_response: dict | None = None

    @property
    def age_days(self) -> float:
        return (datetime.utcnow() - self.collected_at).total_seconds() / 86400

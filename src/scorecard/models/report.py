from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from scorecard.models.asset import AssetType
from scorecard.models.score import CompositeScore


class ScorecardReport(BaseModel):
    report_id: str
    asset_type: AssetType
    identifier: str
    display_name: str = ""
    composite: CompositeScore
    config_version: str
    created_at: datetime = Field(default_factory=datetime.utcnow)

    def summary(self) -> str:
        c = self.composite
        if c.suppressed:
            return f"{self.identifier}: {c.grade.value} (evidence: {c.evidence_coverage:.0f}%)"
        if c.auto_fail:
            return f"{self.identifier}: F (auto-fail: {'; '.join(c.auto_fail_reasons)})"
        return f"{self.identifier}: {c.grade.value} ({c.score:.1f}/100)"

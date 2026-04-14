from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Grade(str, Enum):
    A_PLUS = "A+"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"
    INSUFFICIENT = "Insufficient Evidence"

    @classmethod
    def from_score(cls, score: float) -> Grade:
        if score >= 85:
            return cls.A_PLUS
        if score >= 75:
            return cls.A
        if score >= 65:
            return cls.B
        if score >= 50:
            return cls.C
        if score >= 35:
            return cls.D
        return cls.F


class ParameterScore(BaseModel):
    parameter_id: str
    name: str
    raw_score: float
    max_points: float
    adjusted_score: float
    source_confidence: float
    evidence_freshness: float
    has_evidence: bool
    reason: str = ""


class PillarScore(BaseModel):
    pillar_id: str
    display_name: str
    weight: float
    raw_total: float
    max_total: float
    percentage: float = Field(description="0-100 percentage within this pillar")
    parameter_scores: list[ParameterScore] = []


class ReasonCode(BaseModel):
    parameter_id: str
    parameter_name: str
    pillar: str
    impact: str = Field(description="positive or negative")
    points_delta: float
    explanation: str


class CompositeScore(BaseModel):
    score: float = Field(ge=0, le=10)
    grade: Grade
    suppressed: bool = False
    auto_fail: bool = False
    auto_fail_reasons: list[str] = []
    evidence_coverage: float
    pillar_scores: list[PillarScore] = []
    top_positive: list[ReasonCode] = []
    top_negative: list[ReasonCode] = []

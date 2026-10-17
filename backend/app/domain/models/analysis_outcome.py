"""Optional coverage metadata for a bounded analysis job."""

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.domain.models.finding import Finding
from app.domain.models.technology_hint import TechnologyHint


class AnalysisScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    eligible_candidates: int = Field(ge=0)
    analyzed_candidates: int = Field(ge=0)
    omitted_candidates: int = Field(ge=0)
    truncated: bool
    reason: Literal["MODEL_CALL_BUDGET"] | None = None

    @model_validator(mode="after")
    def validate_counts(self) -> "AnalysisScope":
        if (
            self.eligible_candidates
            != self.analyzed_candidates + self.omitted_candidates
        ):
            raise ValueError("Analysis scope counts do not balance")
        if self.truncated != (self.omitted_candidates > 0):
            raise ValueError("Truncated must match omitted count")
        if self.truncated != (self.reason == "MODEL_CALL_BUDGET"):
            raise ValueError("Reason must match call-budget truncation")
        return self


@dataclass(frozen=True)
class AnalysisOutcome:
    findings: list[Finding]
    analysis_scope: AnalysisScope | None = None
    technologies: tuple[TechnologyHint, ...] = ()

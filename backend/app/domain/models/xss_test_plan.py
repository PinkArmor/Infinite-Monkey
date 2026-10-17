"""Bounded internal output of the LLM-02 XSS test planner."""

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.classification.models import InputReference
from app.domain.models.xss_context_input import XssLlmAnalysisInput
from app.domain.models.xss_context_result import XssContextAssessment

HypothesisType = Literal[
    "DISTINCTIVE_MARKER_CONFIRMATION",
    "HTML_TEXT_DELIMITER_HANDLING",
    "HTML_ATTRIBUTE_DELIMITER_HANDLING",
    "JAVASCRIPT_DELIMITER_HANDLING",
    "URL_ATTRIBUTE_HANDLING",
    "ENCODING_DIFFERENTIAL",
    "CONTEXT_DIFFERENTIAL",
]


@dataclass(frozen=True)
class XssTestPlanningInput:
    packet: XssLlmAnalysisInput
    grounded_assessment: str
    grounded_evidence_ids: tuple[str, ...]
    limitations: tuple[str, ...]

    @classmethod
    def from_grounded(
        cls, packet: XssLlmAnalysisInput, result: XssContextAssessment
    ) -> "XssTestPlanningInput":
        """Copy only parsed authoritative fields; never carry LLM-01 prose."""
        ids = tuple(result.evidence_ids)
        known = {item.id for item in packet.occurrences}
        if len(ids) != len(set(ids)) or not set(ids) <= known:
            raise ValueError("LLM-01 evidence IDs are not grounded in the packet")
        if result.assessment != "insufficient_evidence" and not ids:
            raise ValueError("LLM-01 assessment requires cited evidence")
        if len(result.limitations) != len(set(result.limitations)) or not set(
            packet.limitations
        ) == set(result.limitations):
            raise ValueError("LLM-01 limitations are not grounded in the packet")
        return cls(packet, result.assessment, ids, tuple(result.limitations))


class XssHypothesisSelection(BaseModel):
    """The only two fields Qwen LLM-02 may generate."""

    model_config = ConfigDict(extra="forbid", strict=True)
    hypothesis_type: HypothesisType
    evidence_ids: list[str] = Field(min_length=1, max_length=8)


@dataclass(frozen=True)
class XssTestPlan:
    input: InputReference
    hypothesis_type: HypothesisType
    evidence_ids: tuple[str, ...]
    test_dimension: str
    expected_observation: str
    reason_code: str
    requires_active_request: bool
    plan_source: Literal["DETERMINISTIC_POLICY", "QWEN"]
    evidence_source: Literal["LLM01_CITED", "BACKEND_SELECTED"]
    limitations: tuple[str, ...]
    correlation_sampled: bool
    llm_sampled: bool


@dataclass(frozen=True)
class XssPlanningOutcome:
    status: Literal["PLAN_READY", "NO_PLAN"]
    plan: XssTestPlan | None = None
    no_plan_reason: str | None = None
    next_step_code: str | None = None

    def __post_init__(self) -> None:
        if self.status == "PLAN_READY":
            if self.plan is None or self.no_plan_reason or self.next_step_code:
                raise ValueError("PLAN_READY requires exactly one plan")
        elif self.status == "NO_PLAN":
            if self.plan is not None or not self.no_plan_reason:
                raise ValueError("NO_PLAN requires a reason and no plan")
        else:
            raise ValueError("Unknown planning status")

    @classmethod
    def ready(cls, plan: XssTestPlan) -> "XssPlanningOutcome":
        return cls("PLAN_READY", plan=plan)

    @classmethod
    def no_plan(
        cls, reason: str, next_step_code: str | None = None
    ) -> "XssPlanningOutcome":
        return cls("NO_PLAN", no_plan_reason=reason, next_step_code=next_step_code)

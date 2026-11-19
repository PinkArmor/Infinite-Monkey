from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models.http_transaction import HttpTransaction


class SstiRunState(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    STOPPED_BY_LIMIT = "STOPPED_BY_LIMIT"


class SstiRunStage(StrEnum):
    PLANNING = "PLANNING"
    SENDING_PROBE = "SENDING_PROBE"
    OBSERVING_RESPONSE = "OBSERVING_RESPONSE"
    WAITING_FOR_MODEL_DECISION = "WAITING_FOR_MODEL_DECISION"
    CONFIRMING = "CONFIRMING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    STOPPED_BY_LIMIT = "STOPPED_BY_LIMIT"


class SstiActiveAction(StrEnum):
    STOP = "STOP"
    SEND_MARKER_PROBE = "SEND_MARKER_PROBE"
    REQUEST_CONFIRM = "REQUEST_CONFIRM"
    REQUEST_BYPASS = "REQUEST_BYPASS"


class SstiActiveClassification(StrEnum):
    PAYLOAD_CATALOG_EMPTY = "payload_catalog_empty"
    TEMPLATE_EVALUATED = "template_evaluated"
    REFLECTED_NOT_EVALUATED = "reflected_not_evaluated"
    NO_TEMPLATE_SIGNAL = "no_template_signal"


class SstiActiveCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    source: str
    name: str
    occurrence: int = Field(ge=1)
    path: str | None = None
    masked_value_preview: str
    original_value_hash: str
    eligible_probe_families: list[str]
    initial_observation: str


class SstiPayloadOption(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload_id: str
    family: str
    purpose: str


class SstiActivePlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transaction: HttpTransaction


class SstiActivePlanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[SstiActiveCandidate]
    payload_catalog: list[SstiPayloadOption]
    allowed_actions: list[SstiActiveAction]
    preview: str


class SstiActiveRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    candidate_id: str
    user_confirmed: bool


class SstiActiveEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    request_number: int
    payload_id: str
    reflection_status: str
    engine_hint: str
    evaluation_status: str
    response_status_code: int | None = None
    excerpt: str = ""


class SstiProbeStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_number: int
    action: SstiActiveAction
    payload_id: str
    payload_family: str
    state: Literal["sent", "skipped", "rejected"]
    observation: str
    evidence_ids: list[str] = Field(default_factory=list)
    limitation: str | None = None


class SstiEvidenceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reflection_status: str = "not_tested"
    transformation_status: str = "not_tested"
    structural_status: str = "not_tested"
    differential_status: str = "not_tested"
    verification_status: str = "not_run"
    engine_hint: str = "unknown"
    evaluation_status: str = "not_tested"
    confirmation_status: str = "not_run"


class SstiDecisionTraceEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    source: Literal["rule", "qwen", "policy"]
    stage: str
    input_evidence_ids: list[str] = Field(default_factory=list)
    proposed_action: SstiActiveAction | None = None
    proposed_payload_id: str | None = None
    policy_result: Literal["accepted", "rejected", "not_required"] = "not_required"
    rejection_code: str | None = None
    reason: str


class SstiActiveRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    final_classification: SstiActiveClassification
    observation_confidence: float = Field(ge=0, le=1)
    explanation: str
    limitations: list[str] = Field(default_factory=list)
    evidence_summary: SstiEvidenceSummary
    ssti_family: str | None = None


class SstiActiveRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: SstiRunState
    stage: SstiRunStage
    request_budget_used: int
    request_budget_total: int
    model_decisions_used: int
    model_decisions_total: int
    selected_candidate: SstiActiveCandidate
    steps: list[SstiProbeStep] = Field(default_factory=list)
    evidence: list[SstiActiveEvidence] = Field(default_factory=list)
    evidence_summary: SstiEvidenceSummary
    decision_trace: list[SstiDecisionTraceEntry] = Field(default_factory=list)
    result: SstiActiveRunResult | None = None
    error: str | None = None


class SstiActiveCancelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    run_id: str
    state: SstiRunState

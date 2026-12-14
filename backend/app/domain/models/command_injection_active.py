from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models.http_transaction import (
    HttpRequestData,
    HttpResponseData,
)


class CommandInjectionState(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    STOPPED_BY_LIMIT = "STOPPED_BY_LIMIT"


class CommandInjectionStage(StrEnum):
    PLANNING = "PLANNING"
    BASELINE = "BASELINE"
    PROBING = "PROBING"
    VERIFYING = "VERIFYING"
    CONTROL = "CONTROL"
    TIMING = "TIMING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    STOPPED_BY_LIMIT = "STOPPED_BY_LIMIT"


class CommandInjectionVerdict(StrEnum):
    CONFIRMED_OUTPUT = "confirmed_output"
    CONFIRMED_TIME = "confirmed_time_based"
    NO_OUTPUT_SIGNAL = "no_output_signal"
    INCONCLUSIVE = "inconclusive"


class CommandInjectionPlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request: HttpRequestData
    response: HttpResponseData | None = None
    technology_hint: str | None = Field(default=None, max_length=200)


class CommandInjectionCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    source: Literal["QUERY", "FORM", "JSON"]
    name: str
    occurrence: int = Field(ge=1)
    path: str | None = None
    masked_value_preview: str
    original_value_hash: str
    priority: Literal["high", "normal"]


class CommandInjectionProbeOption(BaseModel):
    model_config = ConfigDict(extra="forbid")

    probe_id: str
    platform: Literal["posix", "windows"]
    purpose: str


class CommandInjectionPlanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[CommandInjectionCandidate]
    probe_catalog: list[CommandInjectionProbeOption]
    recommended_probe_ids: list[str]
    planner_source: Literal["rule", "qwen"]
    planner_reason: str
    request_budget_total: int = 9
    timing_check_supported: bool = True
    timing_probe_id: str
    timing_control_id: str
    timing_pairs: int = 3
    timing_delay_seconds: float = 1.0
    preview: str


class CommandInjectionRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    candidate_id: str
    user_confirmed: bool


class CommandInjectionExchange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_number: int
    kind: Literal["baseline", "probe", "verification", "control", "timing_probe"]
    probe_id: str | None = None
    mutated_input_value: str | None = None
    method: str
    url: str
    request_body: str | None = None
    response_status_code: int | None = None
    elapsed_ms: int | None = Field(default=None, ge=0)
    response_body_excerpt: str = ""
    marker_observed: bool = False
    marker_is_new_vs_baseline: bool = False
    error_code: str | None = None


class CommandInjectionDecisionTrace(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: Literal["rule", "qwen", "policy"]
    stage: str
    reason: str


class CommandInjectionRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: CommandInjectionVerdict
    confidence: float = Field(ge=0, le=1)
    explanation: str
    evidence_summary: str
    limitations: list[str] = Field(default_factory=list)


class CommandInjectionRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: CommandInjectionState
    stage: CommandInjectionStage
    request_budget_used: int
    request_budget_total: int
    selected_candidate: CommandInjectionCandidate
    exchanges: list[CommandInjectionExchange] = Field(default_factory=list)
    decision_trace: list[CommandInjectionDecisionTrace] = Field(default_factory=list)
    result: CommandInjectionRunResult | None = None
    error: str | None = None


class CommandInjectionCancelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    run_id: str
    state: CommandInjectionState

"""Models for the behaviour-driven workflow: input surface, preliminary test, family probe.

Contract: docs/workflow-redesign.md, sections 5 and 6. Nothing here changes the v0.0
``HttpTransaction`` / ``Finding`` / ``Evidence`` shapes.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.finding import Finding
from app.domain.models.knowledge import KnowledgeNote

InputLocationName = Literal["query", "form", "json", "path", "cookie", "header", "xml"]
DataType = Literal[
    "integer",
    "decimal",
    "boolean",
    "uuid",
    "email",
    "url",
    "jwt",
    "json",
    "date",
    "empty",
    "string",
]
ObservationKind = Literal[
    "reflection",
    "transformation",
    "error_signature",
    "status_differential",
    "content_differential",
    "timing_differential",
    "state_differential",
    "type_validation",
    "boundary",
    "expression_evaluated",
    "no_reaction",
]
Strength = Literal["strong", "moderate", "weak"]
Priority = Literal[
    "recommended",
    "low_priority",
    "insufficient_evidence",
    "context_required",
    "unsupported",
]
RunState = Literal[
    "QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"
]

REQUEST_BUDGET_DEFAULT = 12
REQUEST_BUDGET_MIN = 3
REQUEST_BUDGET_MAX = 40


class TestableInput(BaseModel):
    __test__ = False  # not a pytest class

    input_id: str
    location: InputLocationName
    name: str
    value_preview: str
    data_type: DataType
    occurrence: int
    testable: bool
    suggested: bool
    note: str | None = None


class ProbeProfile(BaseModel):
    profile_id: str
    label: str
    purpose: str
    max_requests_per_input: int
    default: bool


class InputSurfaceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # A captured request; the response is optional because a baseline is re-acquired.
    transaction: BugTriageRequest


class InputSurfaceResponse(BaseModel):
    status: Literal["success"] = "success"
    inputs: list[TestableInput]
    profiles: list[ProbeProfile]
    request_budget_default: int = REQUEST_BUDGET_DEFAULT
    request_budget_min: int = REQUEST_BUDGET_MIN
    request_budget_max: int = REQUEST_BUDGET_MAX
    limitations: list[str] = Field(default_factory=list)


class PreliminaryRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transaction: BugTriageRequest
    input_ids: list[str] = Field(default_factory=list)
    profiles: list[str] = Field(default_factory=list)
    custom_payloads: list[str] = Field(default_factory=list)
    custom_mode: Literal["append", "replace"] = "append"
    request_budget: int = REQUEST_BUDGET_DEFAULT
    user_confirmed: bool = False


class Baseline(BaseModel):
    status_code: int | None = None
    length: int | None = None
    content_type: str | None = None
    response_time_ms: int | None = None
    redirect_location: str | None = None
    set_cookie_names: list[str] = Field(default_factory=list)
    stable: bool = False
    note: str | None = None


class ProbeExchange(BaseModel):
    """One request the tool sent and what came back."""

    number: int
    input_id: str | None = None  # None for a baseline request
    profile_id: str
    probe_id: str
    payload: str
    sent_value: str
    request_line: str
    status_code: int | None = None
    length: int | None = None
    response_time_ms: int | None = None
    observation: str


class BehaviorObservation(BaseModel):
    observation_id: str
    input_id: str
    kind: ObservationKind
    summary: str
    detail: str
    exchange_numbers: list[int] = Field(default_factory=list)
    evidence_excerpt: str = ""
    possible_families: list[str] = Field(default_factory=list)
    strength: Strength
    limitations: list[str] = Field(default_factory=list)


class TestRecommendation(BaseModel):
    __test__ = False  # not a pytest class

    family: str
    domain: Literal["injection", "authentication", "authorization"]
    priority: Priority
    reason: str
    supporting_observations: list[str] = Field(default_factory=list)
    required_context: list[str] = Field(default_factory=list)
    analyzer_available: bool
    verification_requirement: str


class PreliminaryRun(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    state: RunState
    request_budget_total: int
    request_budget_used: int
    baseline: Baseline | None = None
    exchanges: list[ProbeExchange] = Field(default_factory=list)
    observations: list[BehaviorObservation] = Field(default_factory=list)
    recommendations: list[TestRecommendation] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    error: str | None = None


class PreliminaryCancelResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    state: RunState


class FamilyProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transaction: BugTriageRequest
    input_ids: list[str] = Field(default_factory=list)
    request_budget: int = REQUEST_BUDGET_DEFAULT
    # SQL only: inputs nothing else confirmed also get sleep payloads.
    time_based: bool = True
    user_confirmed: bool = False


class ProbedInput(BaseModel):
    input_id: str
    tested: bool
    reaction: str


class ProbeSummary(BaseModel):
    family: str
    request_budget: int
    requests_used: int
    inputs: list[ProbedInput] = Field(default_factory=list)
    exchanges: list[ProbeExchange] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class FamilyProbeResponse(BaseModel):
    """Findings of a specialised probe run, in the unchanged ``Finding`` shape."""

    status: Literal["success"] = "success"
    findings: list[Finding]
    probe: ProbeSummary
    # Notes retrieved for the weaknesses reported; filled by the route.
    knowledge: list[KnowledgeNote] = Field(default_factory=list)
    knowledge_retriever: str | None = None

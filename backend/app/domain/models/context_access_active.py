"""Domain wire models for Context-Dependent Access Control active testing and replay."""

from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpTransaction


class ContextAccessMutation(BaseModel):
    variant_id: str = ""
    operation: Literal[
        "remove",
        "set",
        "replace_body",
        "set_collection",
        "change_content_type",
    ]
    fields: list[str] = Field(default_factory=list)
    value_preview: str | None = None
    description: str
    logic_ids: list[str] = Field(default_factory=list)


class ContextAccessVariant(BaseModel):
    variant_id: str
    label: str
    mutations: list[ContextAccessMutation]
    body_preview: str
    content_type: str
    expected_signal: str


class ContextAccessActiveCandidate(BaseModel):
    candidate_id: str
    bug_type: str
    label: str
    reason: str
    mutations: list[ContextAccessMutation]
    variants: list[ContextAccessVariant] = Field(default_factory=list)
    body_preview: str
    expected_signal: str
    source_logic_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""


class ContextAccessActivePlanRequest(BaseModel):
    transaction: HttpTransaction
    hypothesis_types: list[str] = Field(default_factory=list, max_length=3)


class ContextAccessActiveSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float
    mechanism: str = ""


class ContextAccessActivePlanResponse(BaseModel):
    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[ContextAccessActiveCandidate]
    selected_candidate_id: str
    selected_variant_ids: list[str] = Field(default_factory=list)
    used_logic_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""
    decision_reason: str
    retrieved_sources: list[ContextAccessActiveSource]
    preview: str


class ContextAccessActiveRunStartRequest(BaseModel):
    plan_id: str
    candidate_id: str
    user_confirmed: bool


class ContextAccessActiveRequestEvidence(BaseModel):
    method: str
    url: str
    content_type: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class ContextAccessActiveResponseEvidence(BaseModel):
    status_code: int
    content_type: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class ContextAccessActiveChange(BaseModel):
    target: Literal["request", "response"]
    operation: Literal["removed", "added", "changed"]
    location: str
    before: str | None = None
    after: str | None = None
    description: str


class ContextAccessActiveEvidence(BaseModel):
    description: str
    original_request: ContextAccessActiveRequestEvidence
    original_response: ContextAccessActiveResponseEvidence
    request: ContextAccessActiveRequestEvidence
    response: ContextAccessActiveResponseEvidence
    changes: list[ContextAccessActiveChange]
    observed_signals: list[str] = Field(default_factory=list)


class ContextAccessActiveRunResult(BaseModel):
    final_classification: Literal["confirmed_bypass", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    explanation: str
    mutations: list[ContextAccessMutation]
    evidence: list[ContextAccessActiveEvidence]
    tested_variant_ids: list[str] = Field(default_factory=list)
    winning_variant_id: str | None = None
    untested_variant_ids: list[str] = Field(default_factory=list)
    replanned_variant_ids: list[str] = Field(default_factory=list)


class ContextAccessActiveRunResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: Literal["COMPLETED", "FAILED"]
    selected_candidate: ContextAccessActiveCandidate
    result: ContextAccessActiveRunResult | None = None
    error: str | None = None


class ContextAccessActiveConfirmResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    confirmed: bool
    classification: Literal["confirmed_bypass", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    mutations: list[ContextAccessMutation]
    evidence: list[ContextAccessActiveEvidence]
    run_evidence: list[ContextAccessActiveEvidence] = Field(default_factory=list)
    explanation: str

from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpTransaction


class AuthenticationMutation(BaseModel):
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


class AuthenticationVariant(BaseModel):
    variant_id: str
    label: str
    mutations: list[AuthenticationMutation]
    body_preview: str
    content_type: str
    expected_signal: str


class AuthenticationActiveCandidate(BaseModel):
    candidate_id: str
    bug_type: str
    label: str
    reason: str
    mutations: list[AuthenticationMutation]
    variants: list[AuthenticationVariant] = Field(default_factory=list)
    body_preview: str
    expected_signal: str
    source_logic_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""


class AuthenticationActivePlanRequest(BaseModel):
    transaction: HttpTransaction
    hypothesis_types: list[str] = Field(default_factory=list, max_length=3)


class AuthenticationActivePlanResponse(BaseModel):
    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[AuthenticationActiveCandidate]
    selected_candidate_id: str
    selected_variant_ids: list[str] = Field(default_factory=list)
    used_logic_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""
    decision_reason: str
    retrieved_sources: list["AuthenticationActiveSource"]
    preview: str


class AuthenticationActiveRunStartRequest(BaseModel):
    plan_id: str
    candidate_id: str
    user_confirmed: bool


class AuthenticationActiveSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float
    mechanism: str = ""


class AuthenticationActiveRequestEvidence(BaseModel):
    method: str
    url: str
    content_type: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class AuthenticationActiveResponseEvidence(BaseModel):
    status_code: int
    content_type: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class AuthenticationActiveChange(BaseModel):
    target: Literal["request", "response"]
    operation: Literal["removed", "added", "changed"]
    location: str
    before: str | None = None
    after: str | None = None
    description: str


class AuthenticationActiveEvidence(BaseModel):
    description: str
    original_request: AuthenticationActiveRequestEvidence
    original_response: AuthenticationActiveResponseEvidence
    request: AuthenticationActiveRequestEvidence
    response: AuthenticationActiveResponseEvidence
    changes: list[AuthenticationActiveChange]
    observed_signals: list[str] = Field(default_factory=list)


class AuthenticationActiveRunResult(BaseModel):
    final_classification: Literal["confirmed_bypass", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    explanation: str
    mutations: list[AuthenticationMutation]
    evidence: list[AuthenticationActiveEvidence]
    tested_variant_ids: list[str] = Field(default_factory=list)
    winning_variant_id: str | None = None
    untested_variant_ids: list[str] = Field(default_factory=list)
    replanned_variant_ids: list[str] = Field(default_factory=list)


class AuthenticationActiveRunResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: Literal["COMPLETED", "FAILED"]
    selected_candidate: AuthenticationActiveCandidate
    result: AuthenticationActiveRunResult | None = None
    error: str | None = None


class AuthenticationActiveConfirmResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    confirmed: bool
    classification: Literal["confirmed_bypass", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    mutations: list[AuthenticationMutation]
    evidence: list[AuthenticationActiveEvidence]
    run_evidence: list[AuthenticationActiveEvidence] = Field(default_factory=list)
    explanation: str

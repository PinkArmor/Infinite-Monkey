"""Domain wire models for JWT and OAuth active planning, runs, and confirmation."""

from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpTransaction


class JwtOauthMutation(BaseModel):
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


class JwtOauthVariant(BaseModel):
    variant_id: str
    label: str
    mutations: list[JwtOauthMutation]
    body_preview: str
    content_type: str
    expected_signal: str


class JwtOauthActiveCandidate(BaseModel):
    candidate_id: str
    bug_type: str
    label: str
    reason: str
    mutations: list[JwtOauthMutation]
    variants: list[JwtOauthVariant] = Field(default_factory=list)
    body_preview: str
    expected_signal: str
    source_logic_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""


class JwtOauthActivePlanRequest(BaseModel):
    transaction: HttpTransaction
    hypothesis_types: list[str] = Field(default_factory=list, max_length=3)


class JwtOauthActiveSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float
    mechanism: str = ""


class JwtOauthActivePlanResponse(BaseModel):
    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[JwtOauthActiveCandidate]
    selected_candidate_id: str
    selected_variant_ids: list[str] = Field(default_factory=list)
    used_logic_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""
    decision_reason: str
    retrieved_sources: list[JwtOauthActiveSource]
    preview: str


class JwtOauthActiveRunStartRequest(BaseModel):
    plan_id: str
    candidate_id: str
    user_confirmed: bool


class JwtOauthActiveRequestEvidence(BaseModel):
    method: str
    url: str
    content_type: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class JwtOauthActiveResponseEvidence(BaseModel):
    status_code: int
    content_type: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class JwtOauthActiveChange(BaseModel):
    target: Literal["request", "response"]
    operation: Literal["removed", "added", "changed"]
    location: str
    before: str | None = None
    after: str | None = None
    description: str


class JwtOauthActiveEvidence(BaseModel):
    description: str
    original_request: JwtOauthActiveRequestEvidence
    original_response: JwtOauthActiveResponseEvidence
    request: JwtOauthActiveRequestEvidence
    response: JwtOauthActiveResponseEvidence
    changes: list[JwtOauthActiveChange]
    observed_signals: list[str] = Field(default_factory=list)


class JwtOauthActiveRunResult(BaseModel):
    final_classification: Literal["confirmed_bypass", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    explanation: str
    mutations: list[JwtOauthMutation]
    evidence: list[JwtOauthActiveEvidence]
    tested_variant_ids: list[str] = Field(default_factory=list)
    winning_variant_id: str | None = None
    untested_variant_ids: list[str] = Field(default_factory=list)
    replanned_variant_ids: list[str] = Field(default_factory=list)


class JwtOauthActiveRunResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: Literal["COMPLETED", "FAILED"]
    selected_candidate: JwtOauthActiveCandidate
    result: JwtOauthActiveRunResult | None = None
    error: str | None = None


class JwtOauthActiveConfirmResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    confirmed: bool
    classification: Literal["confirmed_bypass", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    mutations: list[JwtOauthMutation]
    evidence: list[JwtOauthActiveEvidence]
    run_evidence: list[JwtOauthActiveEvidence] = Field(default_factory=list)
    explanation: str

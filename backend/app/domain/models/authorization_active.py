from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpTransaction


class AuthorizationMutation(BaseModel):
    variant_id: str
    operation: Literal[
        "replace_path_id",
        "set_query",
        "set_body",
        "set_method",
        "set_header",
    ]
    location: str
    value_preview: str
    description: str
    logic_ids: list[str] = Field(default_factory=list)


class AuthorizationVariant(BaseModel):
    variant_id: str
    label: str
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    mutations: list[AuthorizationMutation]


class AuthorizationCandidate(BaseModel):
    candidate_id: str
    bug_type: str
    label: str
    reason: str
    hypothesis: str
    source_logic_ids: list[str] = Field(default_factory=list)
    variants: list[AuthorizationVariant]


class AuthorizationSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float
    mechanism: str = ""


class AuthorizationPlanRequest(BaseModel):
    transaction: HttpTransaction
    victim_object_reference: str = ""
    victim_marker: str = ""


class AuthorizationPlanResponse(BaseModel):
    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[AuthorizationCandidate]
    selected_candidate_id: str
    selected_variant_ids: list[str]
    used_logic_ids: list[str]
    hypothesis: str
    decision_reason: str
    retrieved_sources: list[AuthorizationSource]
    preview: str


class AuthorizationRunStartRequest(BaseModel):
    plan_id: str
    candidate_id: str
    user_confirmed: bool = False


class AuthorizationRequestEvidence(BaseModel):
    method: str
    url: str
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class AuthorizationResponseEvidence(BaseModel):
    status_code: int
    body: str
    relevant_headers: list[str] = Field(default_factory=list)


class AuthorizationChange(BaseModel):
    location: str
    before: str
    after: str
    description: str


class AuthorizationEvidence(BaseModel):
    description: str
    original_request: AuthorizationRequestEvidence
    original_response: AuthorizationResponseEvidence
    request: AuthorizationRequestEvidence
    response: AuthorizationResponseEvidence
    changes: list[AuthorizationChange]
    owner: str = ""
    marker: str = ""


class AuthorizationRunResult(BaseModel):
    final_classification: Literal["confirmed_horizontal_idor", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    explanation: str
    mutations: list[AuthorizationMutation]
    evidence: list[AuthorizationEvidence]
    tested_variant_ids: list[str]
    winning_variant_id: str | None = None
    untested_variant_ids: list[str]
    replanned_variant_ids: list[str] = Field(default_factory=list)
    scenario_ids: list[str] = Field(default_factory=list)


class AuthorizationRunResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: Literal["COMPLETED", "FAILED"]
    selected_candidate: AuthorizationCandidate
    result: AuthorizationRunResult | None = None
    error: str | None = None


class AuthorizationConfirmResponse(BaseModel):
    status: Literal["success"] = "success"
    run_id: str
    confirmed: bool
    classification: Literal["confirmed_horizontal_idor", "not_confirmed"]
    bug_type: str
    severity: str
    cwe: str
    cvss_score: float
    cvss_vector: str
    evidence: list[AuthorizationEvidence]
    run_evidence: list[AuthorizationEvidence] = Field(default_factory=list)
    explanation: str

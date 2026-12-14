from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpRequestData, HttpResponseData
from app.domain.models.technology_hint import TechnologyHint


class BugTriageRequest(BaseModel):
    request: HttpRequestData
    response: HttpResponseData | None = None


class BoundaryEvidence(BaseModel):
    id: str
    source: str
    description: str


class ReviewHint(BaseModel):
    rule_id: str
    domain: Literal["injection", "authentication", "authorization"]
    family: str
    confidence: Literal["low", "medium", "high"]
    support_status: Literal["supported_now", "triage_only", "planned", "future"]
    reason: str
    evidence_ids: list[str] = Field(default_factory=list)


class TriageAction(BaseModel):
    state: Literal["enabled", "disabled", "hidden"]
    reason_code: str
    reason: str
    requires_confirmation: bool
    evidence_ids: list[str] = Field(default_factory=list)


class BoundaryActions(BaseModel):
    run_xss_analysis: TriageAction
    analyze_xss_anyway: TriageAction


class BackendCapabilities(BaseModel):
    analyzer_mode: Literal["rule", "mock", "llm", "llm_context", "family", "unknown"]
    xss_analysis_supported: bool = True
    authentication_analysis_supported: bool = True
    authorization_analysis_supported: bool = True
    family_analysis_supported: bool = True


class FamilyCapability(BaseModel):
    domain: Literal["injection", "authentication", "authorization"]
    family: str
    support_status: Literal["supported_now", "triage_only", "planned", "future"]


class BugBoundary(BaseModel):
    review_hints: list[ReviewHint] = Field(default_factory=list)
    evidence: list[BoundaryEvidence] = Field(default_factory=list)
    actions: BoundaryActions
    suggested_family: (
        Literal[
            "xss",
            "ssti",
            "os_command_injection",
            "xxe",
            "authentication_logic",
            "jwt_oauth",
            "authorization_logic",
            "context_access_control",
        ]
        | None
    ) = None


class TriageResponse(BaseModel):
    status: Literal["success"] = "success"
    technologies: list[TechnologyHint] = Field(default_factory=list)
    family_catalog: list[FamilyCapability] = Field(default_factory=list)
    bug_boundary: BugBoundary
    backend_capabilities: BackendCapabilities

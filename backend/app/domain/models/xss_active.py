from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models.http_transaction import HttpTransaction


class ActiveRunState(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    STOPPED_BY_LIMIT = "STOPPED_BY_LIMIT"


class ActiveRunStage(StrEnum):
    PLANNING = "PLANNING"
    SENDING_PROBE = "SENDING_PROBE"
    OBSERVING_RESPONSE = "OBSERVING_RESPONSE"
    WAITING_FOR_MODEL_DECISION = "WAITING_FOR_MODEL_DECISION"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    STOPPED_BY_LIMIT = "STOPPED_BY_LIMIT"


class XssActiveAction(StrEnum):
    STOP = "STOP"
    SEND_CONTEXT_PROBE = "SEND_CONTEXT_PROBE"
    SEND_DIFFERENTIAL_PROBE = "SEND_DIFFERENTIAL_PROBE"
    REQUEST_VERIFICATION = "REQUEST_VERIFICATION"
    REQUEST_BYPASS = "REQUEST_BYPASS"


class XssActiveClassification(StrEnum):
    NO_ACTIVE_REFLECTION_SIGNAL = "no_active_reflection_signal"
    ACTIVE_REFLECTION_EVIDENCE = "active_reflection_evidence"
    HARMLESS_ENCODED_REFLECTION = "harmless_encoded_reflection"
    REFLECTED_BUT_NEEDS_BYPASS_ATTEMPT = "reflected_but_needs_bypass_attempt"
    POSSIBLE_XSS_NEEDS_BROWSER_VERIFY = "possible_xss_needs_browser_verify"
    POSSIBLE_FILTER_BYPASS_NEEDS_BROWSER_VERIFY = (
        "possible_filter_bypass_needs_browser_verify"
    )
    INCONCLUSIVE = "inconclusive"


class XssActiveCandidate(BaseModel):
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


class XssPayloadOption(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload_id: str
    family: str
    purpose: str


class XssActivePlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transaction: HttpTransaction


class XssActivePlanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    plan_id: str
    expires_in_seconds: int
    candidates: list[XssActiveCandidate]
    payload_catalog: list[XssPayloadOption]
    allowed_actions: list[XssActiveAction]
    preview: str


class XssActiveRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    candidate_id: str
    user_confirmed: bool


class XssActiveEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    request_number: int
    payload_id: str
    reflection_status: str
    transformation_status: str
    structural_status: str
    context: str
    match_type: str
    response_status_code: int | None = None
    excerpt: str = ""
    render_url: str | None = None


class XssProbeStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_number: int
    action: XssActiveAction
    payload_id: str
    payload_family: str
    state: Literal["sent", "skipped", "rejected"]
    observation: str
    evidence_ids: list[str] = Field(default_factory=list)
    limitation: str | None = None


class XssEvidenceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reflection_status: str = "unknown"
    transformation_status: str = "unknown"
    structural_status: str = "not_tested"
    differential_status: str = "not_tested"
    verification_status: str = "not_run"


class XssDecisionTraceEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    source: Literal["rule", "qwen", "policy", "verifier"]
    stage: str
    input_evidence_ids: list[str] = Field(default_factory=list)
    proposed_action: XssActiveAction | None = None
    proposed_payload_id: str | None = None
    policy_result: Literal["accepted", "rejected", "not_required"] = "not_required"
    rejection_code: str | None = None
    reason: str
    model_output_summary: str | None = None
    raw_model_output_redacted: str | None = None
    created_at: str


class XssActiveRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    final_classification: XssActiveClassification
    observation_confidence: float = Field(ge=0, le=1)
    explanation: str
    limitations: list[str] = Field(default_factory=list)
    evidence_summary: XssEvidenceSummary


class XssActiveRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    run_id: str
    plan_id: str
    state: ActiveRunState
    stage: ActiveRunStage
    request_budget_used: int
    request_budget_total: int
    model_decisions_used: int
    model_decisions_total: int
    selected_candidate: XssActiveCandidate
    steps: list[XssProbeStep] = Field(default_factory=list)
    evidence: list[XssActiveEvidence] = Field(default_factory=list)
    evidence_summary: XssEvidenceSummary
    decision_trace: list[XssDecisionTraceEntry] = Field(default_factory=list)
    result: XssActiveRunResult | None = None
    error: str | None = None


class XssActiveCancelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    run_id: str
    state: ActiveRunState


class BrowserVerificationState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class BrowserVerificationVerdict(StrEnum):
    CONFIRMED_XSS = "confirmed_xss"
    CONFIRMED_SSTI = "confirmed_ssti"
    NOT_CONFIRMED = "not_confirmed"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED_BROWSER_FLOW = "unsupported_browser_flow"
    PAYLOAD_REJECTED_BY_POLICY = "payload_rejected_by_policy"
    BROWSER_UNAVAILABLE = "browser_unavailable"


class BrowserSignalPhase(StrEnum):
    BASELINE = "baseline"
    ATTACK = "attack"


class BrowserSignalType(StrEnum):
    CONSOLE_MARKER = "console_marker"
    WINDOW_MARKER = "window_marker"
    DIALOG_MARKER = "dialog_marker"
    DOM_MARKER = "dom_marker"
    PAGE_ERROR = "page_error"
    CSP_VIOLATION = "csp_violation"
    RESPONSE_STATUS = "response_status"
    FINAL_URL = "final_url"
    EXTERNAL_REQUEST_BLOCKED = "external_request_blocked"
    EXTERNAL_NAVIGATION_BLOCKED = "external_navigation_blocked"


class BrowserPayloadPolicyStatus(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    SKIPPED = "skipped"
    NOT_RUN = "not_run"


class BrowserVerificationStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_active_run_id: str
    candidate_id: str
    user_confirmed: bool
    mode: Literal["headless"] = "headless"
    bypass_run_id: str | None = None


class BrowserPayloadAttempt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attempt_number: int = Field(ge=1)
    payload_id: str
    payload_source: Literal["qwen", "fallback", "policy", "lab_sheet"]
    target_parameter: str
    expected_signal: BrowserSignalType
    payload_template_preview: str
    payload_hash: str | None = None
    encoded_payload_preview: str | None = None
    policy_status: BrowserPayloadPolicyStatus
    reject_reason: str | None = None
    skipped_reason: str | None = None
    executed: bool = False


class BrowserVerificationSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    signal_id: str
    attempt_number: int | None = Field(default=None, ge=1)
    payload_id: str | None = None
    phase: BrowserSignalPhase
    signal_type: BrowserSignalType
    token: str
    observed: bool
    source: str
    excerpt: str = ""
    notes: str | None = None


class BrowserVerificationEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    signal_ids: list[str] = Field(default_factory=list)
    summary: str
    details: str = ""


class BrowserVerificationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    verification_id: str
    source_active_run_id: str
    source_plan_id: str
    candidate_id: str
    state: BrowserVerificationState
    mode: Literal["headless"]
    target_parameter: str
    payload_attempts: list[BrowserPayloadAttempt] = Field(default_factory=list)
    baseline_signals: list[BrowserVerificationSignal] = Field(default_factory=list)
    attack_signals: list[BrowserVerificationSignal] = Field(default_factory=list)
    verdict: BrowserVerificationVerdict | None = None
    confidence: float = Field(default=0.0, ge=0, le=1)
    evidence: list[BrowserVerificationEvidence] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    error: str | None = None
    created_at: str
    updated_at: str


class XssBypassRunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class XssBypassVerdict(StrEnum):
    CONFIRMED_XSS = "confirmed_xss"
    READY_FOR_CONFIRM = "ready_for_confirm"
    NOT_CONFIRMED_AFTER_BYPASS_BUDGET = "not_confirmed_after_bypass_budget"
    PAYLOAD_REJECTED_BY_POLICY = "payload_rejected_by_policy"
    INCONCLUSIVE = "inconclusive"


class XssBypassConfirmedBy(StrEnum):
    QWEN = "qwen"
    FALLBACK = "fallback"
    NONE = "none"


class XssBypassRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_active_run_id: str
    candidate_id: str
    user_confirmed: bool


class XssBypassRound(BaseModel):
    model_config = ConfigDict(extra="forbid")

    round_number: int = Field(ge=1)
    goal: str
    raw_qwen_output_preview: str = ""
    raw_qwen_output_hash: str | None = None
    parser_status: Literal["not_run", "parsed", "failed"] = "not_run"
    schema_error: str | None = None
    proposed_payload_count: int = Field(default=0, ge=0)
    accepted_payload_count: int = Field(default=0, ge=0)
    executed_payload_count: int = Field(default=0, ge=0)
    attempt_numbers: list[int] = Field(default_factory=list)


class XssBypassRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    bypass_run_id: str
    source_active_run_id: str
    source_plan_id: str
    candidate_id: str
    state: XssBypassRunState
    target_parameter: str
    rounds: list[XssBypassRound] = Field(default_factory=list)
    payload_attempts: list[BrowserPayloadAttempt] = Field(default_factory=list)
    baseline_signals: list[BrowserVerificationSignal] = Field(default_factory=list)
    attack_signals: list[BrowserVerificationSignal] = Field(default_factory=list)
    verdict: XssBypassVerdict | None = None
    selected_payload_id: str | None = None
    selected_payload_source: str | None = None
    selected_payload_template: str | None = None
    selected_payload_confirmed: bool = False
    confidence: float = Field(default=0.0, ge=0, le=1)
    confirmed_by: XssBypassConfirmedBy = XssBypassConfirmedBy.NONE
    qwen_success: bool = False
    stopped_reason: str | None = None
    evidence: list[BrowserVerificationEvidence] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    error: str | None = None
    created_at: str
    updated_at: str

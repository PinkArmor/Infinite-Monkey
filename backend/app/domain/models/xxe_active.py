from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models.http_transaction import HttpRequestData


class XxeActiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(
        default_factory=lambda: str(uuid4()), pattern=r"^[0-9a-fA-F-]{36}$"
    )
    candidate_id: str | None = None
    request: HttpRequestData
    user_confirmed: bool


class XxeActivePlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request: HttpRequestData


class XxeActiveRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    plan_id: str = Field(min_length=1, max_length=80)
    candidate_id: str = Field(min_length=1, max_length=80)
    user_confirmed: bool


class XxeActiveCandidate(BaseModel):
    candidate_id: str
    location: str
    path: str
    element: str
    priority: str
    masked_value_preview: str
    testable: bool = True
    reason: str | None = None


class XxeActivePlanResponse(BaseModel):
    plan_id: str
    expires_in_seconds: int
    candidates: list[XxeActiveCandidate]
    recommended_candidate_id: str
    planner_source: str
    planner_reason: str
    request_budget_total: int
    preview: str


class XxeCancelResponse(BaseModel):
    run_id: str
    cancellation_requested: bool

import re
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import PlainTextResponse

from app.api.analyze import AnalyzeResponse
from app.domain.models.xxe_active import (
    XxeActivePlanRequest,
    XxeActivePlanResponse,
    XxeActiveRunRequest,
    XxeCancelResponse,
)
from app.services.analysis_trace import stage_event
from app.services.xxe_active_service import XxeActiveService

router = APIRouter()


def get_service(request: Request) -> XxeActiveService:
    return request.app.state.xxe_active_service


@router.post(
    "/api/v1/xxe/active/plan",
    response_model=XxeActivePlanResponse,
)
def create_xxe_plan(
    request_body: XxeActivePlanRequest,
    service: Annotated[XxeActiveService, Depends(get_service)],
) -> XxeActivePlanResponse:
    return service.create_plan(request_body)


@router.post(
    "/api/v1/xxe/active/runs",
    response_model=AnalyzeResponse,
)
def run_xxe_plan(
    request_body: XxeActiveRunRequest,
    service: Annotated[XxeActiveService, Depends(get_service)],
    request: Request,
) -> AnalyzeResponse:
    finding = service.run_plan(request_body)
    started = getattr(request.state, "analysis_started", None)
    if started is not None:
        stage_event(
            "xxe_active_complete",
            "success",
            started,
            finding_count=1,
        )
    return AnalyzeResponse(findings=[finding])


@router.post(
    "/api/v1/xxe/active/runs/{run_id}/cancel",
    response_model=XxeCancelResponse,
)
def cancel_xxe(
    run_id: str,
    service: Annotated[XxeActiveService, Depends(get_service)],
) -> XxeCancelResponse:
    return service.cancel(run_id)


@router.get("/api/v1/xxe/active/callback/{token}")
def xxe_callback(
    token: str, service: Annotated[XxeActiveService, Depends(get_service)]
) -> PlainTextResponse:
    if not re.fullmatch(r"[a-f0-9]{32}", token) or not service.observe_callback(token):
        return PlainTextResponse("not found", status_code=404)
    return PlainTextResponse(
        f"IMXXE-{token}",
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )

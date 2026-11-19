from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from app.domain.models.authorization_active import (
    AuthorizationPlanRequest,
    AuthorizationRunStartRequest,
)
from app.services.authorization_active_service import (
    AuthorizationActiveError,
    AuthorizationActiveService,
)

router = APIRouter()


def get_service(request: Request) -> AuthorizationActiveService:
    return request.app.state.authorization_active_service


@router.post("/api/v1/authorization/active/plan")
def create_plan(
    body: AuthorizationPlanRequest,
    service: Annotated[AuthorizationActiveService, Depends(get_service)],
):
    try:
        return service.create_plan(
            body.transaction,
            body.victim_object_reference,
            body.victim_marker,
        )
    except AuthorizationActiveError as exc:
        return _error(exc)


@router.post("/api/v1/authorization/active/runs")
def start_run(
    body: AuthorizationRunStartRequest,
    service: Annotated[AuthorizationActiveService, Depends(get_service)],
):
    try:
        return service.start_run(body.plan_id, body.candidate_id, body.user_confirmed)
    except AuthorizationActiveError as exc:
        return _error(exc)


@router.post("/api/v1/authorization/active/runs/{run_id}/confirm")
def confirm_run(
    run_id: str,
    service: Annotated[AuthorizationActiveService, Depends(get_service)],
):
    try:
        return service.confirm(run_id)
    except AuthorizationActiveError as exc:
        return _error(exc)


def _error(exc: AuthorizationActiveError) -> JSONResponse:
    status = 403
    if exc.code.endswith("NOT_FOUND") or exc.code.endswith("EXPIRED"):
        status = 404
    if exc.code.endswith("NO_CANDIDATE") or exc.code.endswith("MISMATCH"):
        status = 422
    if exc.code.endswith("CITATION") or exc.code.endswith("REJECTED"):
        status = 422
    if "MODEL" in exc.code or exc.code.endswith("NOT_READY"):
        status = 503
    return JSONResponse(
        status_code=status,
        content={"status": "error", "error": {"code": exc.code, "message": str(exc)}},
    )

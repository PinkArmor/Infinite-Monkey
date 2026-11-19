from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from app.domain.models.authentication_active import (
    AuthenticationActiveConfirmResponse,
    AuthenticationActivePlanRequest,
    AuthenticationActivePlanResponse,
    AuthenticationActiveRunResponse,
    AuthenticationActiveRunStartRequest,
)
from app.services.authentication_active_service import (
    AuthenticationActiveError,
    AuthenticationActiveService,
)

router = APIRouter()


def get_authentication_active_service(
    request: Request,
) -> AuthenticationActiveService:
    return request.app.state.authentication_active_service


@router.post(
    "/api/v1/authentication/active/plan",
    response_model=AuthenticationActivePlanResponse,
)
def create_authentication_active_plan(
    request_body: AuthenticationActivePlanRequest,
    service: Annotated[
        AuthenticationActiveService,
        Depends(get_authentication_active_service),
    ],
) -> AuthenticationActivePlanResponse | JSONResponse:
    try:
        return service.create_plan(
            request_body.transaction, request_body.hypothesis_types
        )
    except AuthenticationActiveError as exc:
        return _error(exc)


@router.post(
    "/api/v1/authentication/active/runs",
    response_model=AuthenticationActiveRunResponse,
)
def start_authentication_active_run(
    request_body: AuthenticationActiveRunStartRequest,
    service: Annotated[
        AuthenticationActiveService,
        Depends(get_authentication_active_service),
    ],
) -> AuthenticationActiveRunResponse | JSONResponse:
    try:
        return service.start_run(
            request_body.plan_id,
            request_body.candidate_id,
            request_body.user_confirmed,
        )
    except AuthenticationActiveError as exc:
        return _error(exc)


@router.get(
    "/api/v1/authentication/active/runs/{run_id}",
    response_model=AuthenticationActiveRunResponse,
)
def get_authentication_active_run(
    run_id: str,
    service: Annotated[
        AuthenticationActiveService,
        Depends(get_authentication_active_service),
    ],
) -> AuthenticationActiveRunResponse | JSONResponse:
    try:
        return service.get_run(run_id)
    except AuthenticationActiveError as exc:
        return _error(exc)


@router.post(
    "/api/v1/authentication/active/runs/{run_id}/confirm",
    response_model=AuthenticationActiveConfirmResponse,
)
def confirm_authentication_active_run(
    run_id: str,
    service: Annotated[
        AuthenticationActiveService,
        Depends(get_authentication_active_service),
    ],
) -> AuthenticationActiveConfirmResponse | JSONResponse:
    try:
        return service.confirm(run_id)
    except AuthenticationActiveError as exc:
        return _error(exc)


def _error(exc: AuthenticationActiveError) -> JSONResponse:
    return JSONResponse(
        status_code=404
        if exc.code.endswith(
            ("PLAN_NOT_FOUND", "PLAN_EXPIRED", "CANDIDATE_NOT_FOUND", "RUN_NOT_FOUND")
        )
        else 422,
        content={
            "status": "error",
            "error": {"code": exc.code, "message": str(exc)},
        },
    )

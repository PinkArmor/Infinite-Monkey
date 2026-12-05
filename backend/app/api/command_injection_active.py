from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse
from app.domain.models.command_injection_active import (
    CommandInjectionCancelResponse,
    CommandInjectionPlanRequest,
    CommandInjectionPlanResponse,
    CommandInjectionRunResponse,
    CommandInjectionRunStartRequest,
)
from app.services.command_injection_active_service import CommandInjectionActiveService

router = APIRouter()


def get_service(request: Request) -> CommandInjectionActiveService:
    return request.app.state.command_injection_active_service


@router.post(
    "/api/v1/command-injection/active/plan",
    response_model=CommandInjectionPlanResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def create_plan(
    request_body: CommandInjectionPlanRequest,
    service: Annotated[CommandInjectionActiveService, Depends(get_service)],
) -> CommandInjectionPlanResponse:
    return service.create_plan(request_body)


@router.post(
    "/api/v1/command-injection/active/runs",
    response_model=CommandInjectionRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def start_run(
    request_body: CommandInjectionRunStartRequest,
    service: Annotated[CommandInjectionActiveService, Depends(get_service)],
) -> CommandInjectionRunResponse:
    return service.start_run(
        request_body.plan_id,
        request_body.candidate_id,
        request_body.user_confirmed,
    )


@router.get(
    "/api/v1/command-injection/active/runs/{run_id}",
    response_model=CommandInjectionRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def get_run(
    run_id: str,
    service: Annotated[CommandInjectionActiveService, Depends(get_service)],
) -> CommandInjectionRunResponse:
    return service.get_run(run_id)


@router.post(
    "/api/v1/command-injection/active/runs/{run_id}/cancel",
    response_model=CommandInjectionCancelResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def cancel_run(
    run_id: str,
    service: Annotated[CommandInjectionActiveService, Depends(get_service)],
) -> CommandInjectionCancelResponse:
    return service.cancel(run_id)

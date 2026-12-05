from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse
from app.domain.models.bug_boundary import BugTriageRequest, TriageResponse
from app.services.analysis_trace import stage_event
from app.services.bug_boundary_service import BugBoundaryService
from app.services.ssti_signals import choose_family_with_model, technology_hint

router = APIRouter()


def _opened_families(result) -> list[str]:
    opened: list[str] = []
    boundary = result.bug_boundary
    if boundary.actions.run_xss_analysis.state == "enabled":
        opened.append("xss")
    for hint in boundary.review_hints:
        if (
            hint.support_status == "supported_now"
            and hint.family
            in {
                "ssti",
                "os_command_injection",
                "xxe",
                "authentication_logic",
                "jwt_oauth",
                "authorization_logic",
                "context_access_control",
            }
            and hint.family not in opened
        ):
            opened.append(hint.family)
    return opened


def get_triage_service(request: Request) -> BugBoundaryService:
    return request.app.state.triage_service


@router.post(
    "/api/v1/triage",
    response_model=TriageResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def triage(
    transaction: BugTriageRequest,
    service: Annotated[BugBoundaryService, Depends(get_triage_service)],
    request: Request,
) -> TriageResponse:
    result = service.triage(transaction, request.app.state.analyzer_mode)
    mode = request.app.state.analyzer_mode
    factory = getattr(request.app.state, "llm_client_factory", None)
    opened = _opened_families(result)
    if result.bug_boundary.suggested_family is None and "xxe" in opened:
        result.bug_boundary.suggested_family = "xxe"
    # Qwen chooses only among the families the rules opened for this request.
    if len(opened) > 1 and mode in {"llm", "llm_context"} and factory is not None:
        try:
            client = factory()
        except Exception:
            client = None
        if client is not None:
            hint = technology_hint(transaction.response)
            prompt = (
                "Choose one security test for this captured transaction only.\n"
                "Do not reuse a family from an earlier request.\n"
                f"technology_hint: {hint or '(none)'}\n"
                f"rule_suggestion: {result.bug_boundary.suggested_family or '(none)'}\n"
                f"opened_by_rules: {', '.join(opened)}\n"
                "Choose authorization_logic when the request names an object "
                "such as id, user id, filename, order, document, message, "
                "report, or receipt.\n"
                "Choose context_access_control when the request involves multi-step "
                "workflow stages, state transitions (approve/cancel/refund/step/status), "
                "Referer/IP provenance checks, route/method overrides, or client-supplied verified/tier context flags.\n"
                "Choose authentication_logic only for credentials or session state.\n"
                "Choose jwt_oauth when JWT Bearer tokens, JWT claims/headers, or OAuth 2.0 parameters (redirect_uri, state, code_challenge, grant_type, client_id) are present.\n"
                "Choose ssti when a template engine is visible.\n"
                "Choose os_command_injection when command execution is suggested by the request and a command test is relevant.\n"
                "Choose xxe when this request contains XML and an external-entity test is relevant.\n"
                "Choose xss when input is reflected and no other family fits.\n"
            )
            chosen = choose_family_with_model(client, prompt, tuple(opened))
            if chosen in opened:
                result.bug_boundary.suggested_family = chosen
    stage_event(
        "triage_complete",
        "success",
        request.state.analysis_started,
        candidate_total=len(result.bug_boundary.review_hints),
    )
    return result

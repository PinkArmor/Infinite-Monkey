"""Active-test planner prompt/parser for Context-Dependent Access Control."""

from __future__ import annotations

from app.rag.auth_active_output import (
    AuthActiveDecision,
    AuthActiveOutputError,
    parse_authentication_active_output,
)
from app.rag.auth_active_prompt import build_authentication_active_prompt

ContextAccessActiveDecision = AuthActiveDecision
ContextAccessActiveOutputError = AuthActiveOutputError


def build_context_access_active_prompt(observation, hits, candidates):
    return build_authentication_active_prompt(observation, hits, candidates)


def parse_context_access_active_output(
    text: str,
    allowed_candidate_ids: set[str],
    allowed_variant_ids: dict[str, set[str]],
    allowed_logic_ids: set[str],
) -> AuthActiveDecision:
    return parse_authentication_active_output(
        text, allowed_candidate_ids, allowed_variant_ids, allowed_logic_ids
    )

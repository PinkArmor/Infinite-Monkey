"""Strict parse and grounding of the two-field LLM-02 choice."""

import json

from pydantic import ValidationError

from app.domain.models.xss_test_plan import (
    XssHypothesisSelection,
    XssTestPlanningInput,
)
from app.services.xss_test_policy import PlanningDecision, XssTestPolicy


class XssTestPlanOutputError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _object_without_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise XssTestPlanOutputError("INVALID_JSON")
        result[key] = value
    return result


class XssTestPlanOutputParser:
    def parse(
        self,
        raw: str,
        planning: XssTestPlanningInput,
        decision: PlanningDecision,
    ) -> XssHypothesisSelection:
        if not isinstance(raw, str) or len(raw) > 8192:
            raise XssTestPlanOutputError("INVALID_SCHEMA")
        try:
            payload = json.loads(
                raw,
                object_pairs_hook=_object_without_duplicate_keys,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
            )
        except XssTestPlanOutputError:
            raise
        except (ValueError, UnicodeError, RecursionError):
            raise XssTestPlanOutputError("INVALID_JSON") from None
        if not isinstance(payload, dict):
            raise XssTestPlanOutputError("INVALID_JSON")
        if set(payload) != {"hypothesis_type", "evidence_ids"}:
            raise XssTestPlanOutputError("INVALID_SCHEMA")
        try:
            selection = XssHypothesisSelection.model_validate(payload)
        except ValidationError:
            raise XssTestPlanOutputError("INVALID_SCHEMA") from None
        if selection.hypothesis_type not in decision.allowed_hypotheses:
            raise XssTestPlanOutputError("FORBIDDEN_HYPOTHESIS")
        ids = tuple(selection.evidence_ids)
        if len(ids) != len(set(ids)):
            raise XssTestPlanOutputError("DUPLICATE_EVIDENCE_ID")
        if not set(ids) <= set(decision.available_evidence_ids):
            raise XssTestPlanOutputError("UNKNOWN_EVIDENCE_ID")
        if not XssTestPolicy.compatible_selection(
            planning, selection.hypothesis_type, ids
        ):
            raise XssTestPlanOutputError("INCOMPATIBLE_EVIDENCE")
        return selection

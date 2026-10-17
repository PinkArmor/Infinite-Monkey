"""Strict JSON parsing and deterministic evidence-ID/policy validation."""

import json
import re
from typing import Any

from pydantic import ValidationError

from app.domain.models.xss_context_input import XssLlmAnalysisInput
from app.domain.models.xss_context_result import XssContextAssessment
from app.parsers.grounding_reason import GroundingReason
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssOutputJsonError,
    XssOutputSchemaError,
    XssOutputSizeError,
)

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_UNSUPPORTED_CLAIM = re.compile(
    r"\b(?:confirmed xss|definitely vulnerable|safe from xss|"
    r"not vulnerable|properly sanitized|fully safe)\b",
    re.IGNORECASE,
)


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("Non-JSON number")


def _clean_text(value: str) -> str:
    return _CONTROL.sub(" ", value).strip()


class XssContextOutputParser:
    def __init__(self, max_response_chars: int = 64_000):
        self.max_response_chars = max_response_chars

    def parse(self, raw: str, packet: XssLlmAnalysisInput) -> XssContextAssessment:
        if not isinstance(raw, str) or not raw.strip():
            raise XssOutputJsonError("Model output must be a JSON object")
        if len(raw) > self.max_response_chars:
            raise XssOutputSizeError("Model output exceeds parser limit")
        try:
            payload = json.loads(
                raw,
                object_pairs_hook=_object_without_duplicates,
                parse_constant=_reject_constant,
            )
        except (ValueError, UnicodeError, RecursionError):
            raise XssOutputJsonError("Model output is invalid JSON") from None
        if not isinstance(payload, dict):
            raise XssOutputJsonError("Model output must be a JSON object")
        try:
            result = XssContextAssessment.model_validate(payload)
        except ValidationError:
            raise XssOutputSchemaError("Model output has an invalid schema") from None
        result = result.model_copy(
            update={
                "reasoning_summary": _clean_text(result.reasoning_summary),
                "next_test_hypothesis": _clean_text(result.next_test_hypothesis),
            }
        )
        if not result.reasoning_summary or not result.next_test_hypothesis:
            raise XssOutputSchemaError("Model explanation is empty")
        unsupported_reason = _UNSUPPORTED_CLAIM.search(result.reasoning_summary)
        unsupported_next_step = _UNSUPPORTED_CLAIM.search(result.next_test_hypothesis)
        if unsupported_reason or unsupported_next_step:
            raise XssOutputGroundingError(
                "Model claimed unsupported certainty",
                reason_code=GroundingReason.UNSUPPORTED_CERTAINTY,
            )
        ids = {item.id for item in packet.occurrences}
        if len(result.evidence_ids) != len(set(result.evidence_ids)) or any(
            item not in ids for item in result.evidence_ids
        ):
            raise XssOutputGroundingError(
                "Model cited unknown or duplicate evidence IDs",
                reason_code=GroundingReason.INVALID_EVIDENCE_ID,
            )
        if result.assessment != "insufficient_evidence" and not result.evidence_ids:
            raise XssOutputGroundingError(
                "Assessment requires a cited occurrence",
                reason_code=GroundingReason.ASSESSMENT_EVIDENCE_REQUIRED,
            )
        if packet.forced_insufficient and result.assessment != "insufficient_evidence":
            raise XssOutputGroundingError(
                "Evidence requires insufficient assessment",
                reason_code=GroundingReason.FORCED_INSUFFICIENT_POLICY,
            )
        if result.assessment == "harmless_reflection" and not packet.harmless_eligible:
            raise XssOutputGroundingError(
                "Harmless assessment is not supported",
                reason_code=GroundingReason.HARMLESS_NOT_ELIGIBLE,
            )
        if len(result.limitations) != len(set(result.limitations)) or any(
            item not in packet.limitations for item in result.limitations
        ):
            raise XssOutputGroundingError(
                "Model invented a limitation",
                reason_code=GroundingReason.LIMITATION_INVALID,
            )
        if not set(packet.limitations) <= set(result.limitations):
            raise XssOutputGroundingError(
                "Model omitted a required limitation",
                reason_code=GroundingReason.LIMITATION_MISSING,
            )
        return result

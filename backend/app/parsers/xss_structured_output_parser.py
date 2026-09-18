import json
import time
from typing import Any

from pydantic import ValidationError

from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.services.analysis_trace import stage_event


class XssOutputError(ValueError):
    """Safe parser failure that never includes raw model output or source evidence."""


class XssOutputJsonError(XssOutputError):
    pass


class XssOutputSizeError(XssOutputError):
    pass


class XssOutputSchemaError(XssOutputError):
    pass


class XssOutputGroundingError(XssOutputError):
    pass


class _DuplicateJsonKeyError(ValueError):
    pass


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError
        result[key] = value
    return result


def _reject_nonstandard_number(_: str) -> None:
    raise ValueError


class XssStructuredOutputParser:
    """Parse one JSON object, validate its schema, then ground it in AI-02 input."""

    def __init__(self, max_response_chars: int = 64_000):
        if isinstance(max_response_chars, bool) or not isinstance(
            max_response_chars, int
        ):
            raise TypeError("max_response_chars must be an integer")
        if max_response_chars < 1:
            raise ValueError("max_response_chars must be positive")
        self.max_response_chars = max_response_chars

    def parse(
        self, raw_response: str, analysis_input: XssAnalysisInput
    ) -> XssAnalysisResult:
        parse_started = time.perf_counter()
        if not isinstance(analysis_input, XssAnalysisInput):
            raise TypeError("analysis_input must be an XssAnalysisInput")
        if not isinstance(raw_response, str) or not raw_response.strip():
            raise XssOutputJsonError("Model output must be a nonempty JSON object.")
        if len(raw_response) > self.max_response_chars:
            raise XssOutputSizeError("Model output exceeds the parser size limit.")

        try:
            payload = json.loads(
                raw_response,
                object_pairs_hook=_object_without_duplicate_keys,
                parse_constant=_reject_nonstandard_number,
            )
        except (
            json.JSONDecodeError,
            UnicodeError,
            RecursionError,
            _DuplicateJsonKeyError,
            ValueError,
        ):
            raise XssOutputJsonError(
                "Model output is not one strict JSON object."
            ) from None
        if not isinstance(payload, dict):
            raise XssOutputJsonError("Model output must be one JSON object.")

        try:
            result = XssAnalysisResult.model_validate(payload)
        except ValidationError:
            raise XssOutputSchemaError(
                "Model output does not match XssAnalysisResult."
            ) from None

        stage_event("output_parse", "success", parse_started)
        grounding_started = time.perf_counter()
        self._validate_grounding(result, analysis_input)
        stage_event("grounding", "success", grounding_started)
        return result

    def _validate_grounding(
        self, result: XssAnalysisResult, source: XssAnalysisInput
    ) -> None:
        parameter_name = source.parameter.name
        if result.parameter is not None and result.parameter != parameter_name:
            raise XssOutputGroundingError(
                "Model parameter is not the selected source parameter."
            )

        source_contexts = {location.context for location in source.reflection.locations}
        if result.context is not None and result.context not in source_contexts:
            raise XssOutputGroundingError(
                "Model context is not present in source reflections."
            )

        source_excerpts = {location.excerpt for location in source.reflection.locations}
        if any(item not in source_excerpts for item in result.evidence):
            raise XssOutputGroundingError(
                "Model evidence is not copied from a source reflection excerpt."
            )

        conclusive_reflection = {
            "reflected_xss_candidate",
            "harmless_reflection",
        }
        if result.classification in conclusive_reflection:
            if not source.reflection.found:
                raise XssOutputGroundingError(
                    "Reflection classification requires a source reflection."
                )
            if result.xss_type != "reflected":
                raise XssOutputGroundingError(
                    "Reflection classification requires xss_type reflected."
                )
            if result.parameter != parameter_name:
                raise XssOutputGroundingError(
                    "Reflection classification requires the selected parameter."
                )
            if result.context is None or result.context == "UNKNOWN":
                raise XssOutputGroundingError(
                    "Reflection classification requires a known source context."
                )
            if not result.evidence:
                raise XssOutputGroundingError(
                    "Reflection classification requires grounded evidence."
                )
            if not any(
                location.excerpt in result.evidence
                and location.context == result.context
                for location in source.reflection.locations
            ):
                raise XssOutputGroundingError(
                    "Reflection needs cited evidence in a matching known context."
                )

        if (
            source.reflection.truncated
            and result.classification != "insufficient_evidence"
        ):
            raise XssOutputGroundingError(
                "Truncated evidence requires insufficient_evidence classification."
            )
        if (
            source.reflection.evidence_sampled
            and result.classification == "harmless_reflection"
        ):
            raise XssOutputGroundingError(
                "A sampled evidence set cannot support harmless_reflection."
            )

        if result.classification == "no_xss":
            if source.reflection.found:
                raise XssOutputGroundingError(
                    "no_xss conflicts with an observed source reflection."
                )
            if (
                result.xss_type is not None
                or result.context is not None
                or result.evidence
            ):
                raise XssOutputGroundingError(
                    "no_xss cannot claim reflection type, context, or evidence."
                )

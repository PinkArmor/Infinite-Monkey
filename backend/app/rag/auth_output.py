import json
from dataclasses import dataclass

from app.rag.output_validation import (
    OutputValidationError,
    require_sentence,
    require_texts,
)


class AuthOutputError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class AuthHypothesis:
    type: str
    reason: str
    evidence: tuple[str, ...]
    missing_information: tuple[str, ...]
    recommended_checks: tuple[str, ...]


@dataclass(frozen=True)
class AuthModelOutput:
    endpoint_function: str
    hypotheses: tuple[AuthHypothesis, ...]


def parse_authentication_output(
    text: str, observation: str, categories: set[str]
) -> AuthModelOutput:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuthOutputError("OUTPUT_JSON_INVALID") from exc
    if not isinstance(payload, dict):
        raise AuthOutputError("OUTPUT_SCHEMA_INVALID")
    if set(payload) != {"endpoint_function", "hypotheses"}:
        raise AuthOutputError("OUTPUT_SCHEMA_INVALID")
    endpoint_function = _sentence(payload.get("endpoint_function"))
    hypotheses_payload = payload.get("hypotheses")
    if not isinstance(hypotheses_payload, list) or len(hypotheses_payload) > 3:
        raise AuthOutputError("OUTPUT_SCHEMA_INVALID")
    hypotheses = tuple(
        _hypothesis(item, observation, categories) for item in hypotheses_payload
    )
    return AuthModelOutput(endpoint_function, hypotheses)


def _hypothesis(item: object, observation: str, categories: set[str]) -> AuthHypothesis:
    if not isinstance(item, dict):
        raise AuthOutputError("OUTPUT_SCHEMA_INVALID")
    expected = {
        "type",
        "reason",
        "evidence",
        "missing_information",
        "recommended_checks",
    }
    if set(item) != expected:
        raise AuthOutputError("OUTPUT_SCHEMA_INVALID")
    mechanism = item.get("type")
    if not isinstance(mechanism, str) or mechanism not in categories:
        raise AuthOutputError("OUTPUT_SCHEMA_INVALID")
    reason = _sentence(item.get("reason"))
    evidence = _texts(item.get("evidence"), minimum=1)
    for quote in evidence:
        if quote not in observation:
            raise AuthOutputError("OUTPUT_GROUNDING_FAILED")
    return AuthHypothesis(
        type=mechanism,
        reason=reason,
        evidence=evidence,
        missing_information=_texts(item.get("missing_information"), minimum=0),
        recommended_checks=_texts(item.get("recommended_checks"), minimum=0, maximum=3),
    )


def _sentence(value: object) -> str:
    try:
        return require_sentence(value)
    except OutputValidationError as exc:
        raise AuthOutputError(exc.code) from exc


def _texts(
    value: object, *, minimum: int, maximum: int | None = None
) -> tuple[str, ...]:
    try:
        return require_texts(value, minimum=minimum, maximum=maximum)
    except OutputValidationError as exc:
        raise AuthOutputError(exc.code) from exc

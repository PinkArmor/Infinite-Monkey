import json
from dataclasses import dataclass

from app.rag.output_validation import (
    OutputValidationError,
    require_sentence,
    require_texts,
)


class AuthorizationOutputError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class AuthorizationHypothesis:
    type: str
    reason: str
    evidence: tuple[str, ...]
    missing_information: tuple[str, ...]
    recommended_checks: tuple[str, ...]


@dataclass(frozen=True)
class AuthorizationModelOutput:
    endpoint_function: str
    hypotheses: tuple[AuthorizationHypothesis, ...]


def parse_authorization_output(text: str, observation: str, categories: set[str]):
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuthorizationOutputError("OUTPUT_JSON_INVALID") from exc
    if not isinstance(payload, dict) or set(payload) != {
        "endpoint_function",
        "hypotheses",
    }:
        raise AuthorizationOutputError("OUTPUT_SCHEMA_INVALID")
    try:
        endpoint = require_sentence(payload.get("endpoint_function"))
    except OutputValidationError as exc:
        raise AuthorizationOutputError(exc.code) from exc
    rows = payload.get("hypotheses")
    if not isinstance(rows, list) or len(rows) > 2:
        raise AuthorizationOutputError("OUTPUT_SCHEMA_INVALID")
    hypotheses = tuple(_hypothesis(item, observation, categories) for item in rows)
    return AuthorizationModelOutput(endpoint, hypotheses)


def _hypothesis(item: object, observation: str, categories: set[str]):
    if not isinstance(item, dict):
        raise AuthorizationOutputError("OUTPUT_SCHEMA_INVALID")
    expected = {
        "type",
        "reason",
        "evidence",
        "missing_information",
        "recommended_checks",
    }
    if set(item) != expected:
        raise AuthorizationOutputError("OUTPUT_SCHEMA_INVALID")
    mechanism = item.get("type")
    if not isinstance(mechanism, str) or mechanism not in categories:
        raise AuthorizationOutputError("OUTPUT_SCHEMA_INVALID")
    try:
        reason = require_sentence(item.get("reason"))
        evidence = require_texts(item.get("evidence"), minimum=1)
        missing = require_texts(item.get("missing_information"), minimum=0, maximum=1)
        checks = require_texts(item.get("recommended_checks"), minimum=0, maximum=1)
    except OutputValidationError as exc:
        raise AuthorizationOutputError(exc.code) from exc
    for quote in evidence:
        if quote not in observation:
            raise AuthorizationOutputError("OUTPUT_GROUNDING_FAILED")
    return AuthorizationHypothesis(mechanism, reason, evidence, missing, checks)

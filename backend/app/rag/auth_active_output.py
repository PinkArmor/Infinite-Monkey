from __future__ import annotations

import json
from dataclasses import dataclass


class AuthActiveOutputError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class AuthActiveDecision:
    candidate_id: str
    variant_ids: list[str]
    used_logic_ids: list[str]
    hypothesis: str
    reason: str


def parse_authentication_active_output(
    text: str,
    allowed_candidate_ids: set[str],
    allowed_variant_ids: dict[str, set[str]],
    allowed_logic_ids: set[str],
) -> AuthActiveDecision:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_JSON_INVALID") from exc
    expected = {
        "candidate_id",
        "variant_ids",
        "used_logic_ids",
        "hypothesis",
        "reason",
    }
    if not isinstance(payload, dict) or set(payload) != expected:
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID")
    candidate_id = payload.get("candidate_id")
    variant_ids = payload.get("variant_ids")
    used_logic_ids = payload.get("used_logic_ids")
    hypothesis = payload.get("hypothesis")
    reason = payload.get("reason")
    if candidate_id not in allowed_candidate_ids:
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID")
    if (
        not isinstance(variant_ids, list)
        or not variant_ids
        or len(variant_ids) > 3
        or any(not isinstance(item, str) for item in variant_ids)
        or not set(variant_ids).issubset(allowed_variant_ids[candidate_id])
    ):
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID")
    if (
        not isinstance(used_logic_ids, list)
        or not used_logic_ids
        or len(used_logic_ids) > 3
        or any(not isinstance(item, str) for item in used_logic_ids)
        or not set(used_logic_ids).issubset(allowed_logic_ids)
    ):
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID")
    if (
        not isinstance(hypothesis, str)
        or not hypothesis.strip()
        or len(hypothesis.strip()) > 320
    ):
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID")
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 240:
        raise AuthActiveOutputError("AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID")
    return AuthActiveDecision(
        candidate_id,
        list(dict.fromkeys(variant_ids)),
        list(dict.fromkeys(used_logic_ids)),
        hypothesis.strip(),
        reason.strip(),
    )

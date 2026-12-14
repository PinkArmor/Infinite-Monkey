"""Safe structural observation builder for Context-Dependent Access Control."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from app.domain.models.http_transaction import HttpTransaction
from app.observation.secrets import SecretRedactor
from app.services.http_normalizer import header_entries, media_type

_STATIC_EXT = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map)$", re.I)

_WORKFLOW_SEGMENTS = frozenset(
    {
        "checkout",
        "wizard",
        "onboarding",
        "workflow",
        "step",
        "step1",
        "step2",
        "step3",
        "stage",
        "confirm",
        "finalize",
        "complete",
        "approve",
        "cancel",
        "refund",
        "unlock",
        "ship",
        "export",
        "transfer",
        "claim",
        "submit",
        "review",
        "internal",
    }
)

_WORKFLOW_PARAMS = frozenset({"step", "stage", "phase", "next_step", "current_step"})
_STATE_PARAMS = frozenset({"status", "state", "action", "workflow_state", "transition"})
_CLIENT_ATTR_PARAMS = frozenset(
    {
        "approved",
        "verified",
        "is_verified",
        "confirmed",
        "mfa_passed",
        "paid",
        "bypass",
        "tier",
        "role_context",
        "fee_waived",
        "discount",
        "internal",
        "approved_by",
    }
)
_ALL_CONTEXT_PARAMS = _WORKFLOW_PARAMS | _STATE_PARAMS | _CLIENT_ATTR_PARAMS

_PROVENANCE_HEADERS = (
    "referer",
    "origin",
    "x-forwarded-for",
    "x-real-ip",
    "x-client-ip",
    "x-custom-ip-authorization",
)
_OVERRIDE_HEADERS = (
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-method-override",
)
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/-]{1,40}$")
_SENSITIVE_FIELDS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "authorization",
        "cookie",
        "code_verifier",
    }
)
_RESPONSE_LIMIT = 240


@dataclass(frozen=True)
class ContextAccessSignals:
    workflow_segments: tuple[str, ...]
    workflow_params: dict[str, str]
    state_params: dict[str, str]
    client_attr_params: dict[str, str]
    provenance_headers: tuple[str, ...]
    override_headers: tuple[str, ...]
    param_locations: dict[str, str]


def _extract_input_pairs(transaction: HttpTransaction) -> list[tuple[str, str, str]]:
    """Return (location, name, value) pairs from query, JSON object, and form body."""
    pairs: list[tuple[str, str, str]] = []
    request = transaction.request
    split = urlsplit(request.url)
    for name, value in parse_qsl(split.query, keep_blank_values=True):
        pairs.append(("query", name, value))
    body = (request.body or "").strip()
    ct = media_type(header_entries(request)) or ""
    if body.startswith("{") or ct == "application/json":
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for key, val in obj.items():
                if isinstance(val, bool):
                    val_str = "true" if val else "false"
                elif isinstance(val, (str, int, float)):
                    val_str = str(val)
                else:
                    continue
                pairs.append(("json", str(key), val_str))
    elif "=" in body or ct == "application/x-www-form-urlencoded":
        for name, value in parse_qsl(body, keep_blank_values=True):
            pairs.append(("form", name, value))
    return pairs


def extract_context_access_signals(
    transaction: HttpTransaction,
) -> ContextAccessSignals:
    path = (urlsplit(transaction.request.url).path or "/").lower()
    raw_segments = [part for part in path.strip("/").split("/") if part]
    workflow_segments = tuple(seg for seg in raw_segments if seg in _WORKFLOW_SEGMENTS)

    workflow_params: dict[str, str] = {}
    state_params: dict[str, str] = {}
    client_attr_params: dict[str, str] = {}
    param_locations: dict[str, str] = {}

    for loc, name, value in _extract_input_pairs(transaction):
        lname = name.lower()
        if lname in _SENSITIVE_FIELDS or lname not in _ALL_CONTEXT_PARAMS:
            continue
        param_locations.setdefault(lname, loc)
        if lname in _WORKFLOW_PARAMS and lname not in workflow_params:
            workflow_params[lname] = value
        elif lname in _STATE_PARAMS and lname not in state_params:
            state_params[lname] = value
        elif lname in _CLIENT_ATTR_PARAMS and lname not in client_attr_params:
            client_attr_params[lname] = value

    req_header_names = {
        item.name.lower() for item in header_entries(transaction.request)
    }
    provenance_headers = tuple(h for h in _PROVENANCE_HEADERS if h in req_header_names)
    override_headers = tuple(h for h in _OVERRIDE_HEADERS if h in req_header_names)

    return ContextAccessSignals(
        workflow_segments=workflow_segments,
        workflow_params=workflow_params,
        state_params=state_params,
        client_attr_params=client_attr_params,
        provenance_headers=provenance_headers,
        override_headers=override_headers,
        param_locations=param_locations,
    )


def _safe_param_summary(mapping: dict[str, str]) -> str:
    items: list[str] = []
    for key, val in sorted(mapping.items())[:6]:
        cleaned = val.strip()
        if (
            cleaned
            and _SAFE_VALUE.fullmatch(cleaned)
            and not cleaned.startswith("http")
        ):
            items.append(f"{key}={cleaned}")
        else:
            items.append(key)
    return ", ".join(items)


def build_context_access_observation(transaction: HttpTransaction) -> str:
    """Summarize context-dependent access control cues without exposing secrets."""
    redactor = SecretRedactor(transaction)
    request = transaction.request
    split = urlsplit(request.url)
    path = split.path or "/"
    content_type = media_type(header_entries(request)) or "absent"
    parts = [
        f"{request.method.upper()} {path}.",
        f"Content-Type: {content_type}.",
    ]
    if _STATIC_EXT.search(path):
        parts.append("Static asset request.")

    signals = extract_context_access_signals(transaction)
    if signals.workflow_segments:
        parts.append(
            "Workflow path stages: " + ", ".join(signals.workflow_segments[:4]) + "."
        )
    if signals.workflow_params:
        parts.append(
            "Context workflow parameters: "
            + _safe_param_summary(signals.workflow_params)
            + "."
        )
    if signals.state_params:
        parts.append(
            "Context state parameters: "
            + _safe_param_summary(signals.state_params)
            + "."
        )
    if signals.client_attr_params:
        parts.append(
            "Context client attributes: "
            + _safe_param_summary(signals.client_attr_params)
            + "."
        )
    if signals.provenance_headers:
        parts.append(
            "Context provenance headers: " + ", ".join(signals.provenance_headers) + "."
        )
    if signals.override_headers:
        parts.append(
            "Route or method override headers: "
            + ", ".join(signals.override_headers)
            + "."
        )

    parts.append(f"Status {transaction.response.status_code}.")
    resp_body = (transaction.response.body or "").strip()
    if resp_body.startswith("{"):
        try:
            resp_obj = json.loads(resp_body)
        except json.JSONDecodeError:
            resp_obj = None
        if isinstance(resp_obj, dict) and resp_obj:
            keys = sorted(str(k) for k in resp_obj)[:10]
            parts.append("Response fields: " + "; ".join(keys) + ".")
            for key in ("status", "state", "stage", "step", "error"):
                val = resp_obj.get(key)
                if isinstance(val, str) and _SAFE_VALUE.fullmatch(val.strip()):
                    parts.append(f"Response {key}: {val.strip()}.")
    elif resp_body:
        clean = redactor.mask(resp_body)[:_RESPONSE_LIMIT].replace("\n", " ")
        if clean:
            parts.append(f"Response excerpt: {clean}.")

    return redactor.mask(" ".join(parts))


def has_context_access_signal(observation: str) -> bool:
    text = observation.lower()
    if "static asset request." in text:
        return False
    cues = (
        "workflow path stages:",
        "context workflow parameters:",
        "context state parameters:",
        "context client attributes:",
        "context provenance headers:",
        "route or method override headers:",
    )
    return any(cue in text for cue in cues)

"""Optional LLM review step: build a family-scoped prompt and parse the answer.

The model receives a redacted, truncated view of the transaction plus the passive
features, candidate findings and (when a Retriever is injected) knowledge-base
context, and must answer with JSON matching ``Finding``. Malformed output raises
``LlmOutputError``; it is never turned into ``[]``.
"""

import json
import re
from dataclasses import asdict, is_dataclass
from pathlib import Path

from pydantic import ValidationError

from app.domain.errors import AnalysisError
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction

PROMPT_DIR = Path(__file__).resolve().parents[3] / "prompts"
MAX_BODY_CHARS = 4000
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
SENSITIVE_NAME = re.compile(r"pass|pwd|secret|token|api[-_]?key|otp", re.IGNORECASE)
CODE_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$")


class LlmOutputError(AnalysisError):
    """The model answered, but not with valid findings JSON."""


def load_prompt(name: str) -> str:
    return (PROMPT_DIR / name).read_text(encoding="utf-8")


def _truncate(text: str | None) -> str | None:
    if text is None or len(text) <= MAX_BODY_CHARS:
        return text
    return text[:MAX_BODY_CHARS] + f"... [truncated {len(text) - MAX_BODY_CHARS}]"


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: "[redacted]" if k.lower() in SENSITIVE_HEADERS else v
        for k, v in headers.items()
    }


def redacted_view(transaction: HttpTransaction) -> dict:
    """Transaction view for the prompt; secrets and large bodies are cut."""
    request = transaction.request
    response = transaction.response
    return {
        "request": {
            "method": request.method,
            "url": request.url,
            "headers": _redact_headers(request.headers),
            "parameters": {
                k: "[redacted]" if SENSITIVE_NAME.search(k) else v
                for k, v in request.parameters.items()
            },
            "body": _truncate(request.body),
        },
        "response": {
            "status_code": response.status_code,
            "headers": _redact_headers(response.headers),
            "body": _truncate(response.body),
        },
    }


def _redact_features(value: object) -> object:
    """Mask ``value`` of any ``{"name": <sensitive>, "value": ...}`` record."""
    if isinstance(value, dict):
        redacted = {k: _redact_features(v) for k, v in value.items()}
        if SENSITIVE_NAME.search(str(value.get("name", ""))) and "value" in value:
            redacted["value"] = "[redacted]"
        return redacted
    if isinstance(value, list):
        return [_redact_features(v) for v in value]
    return value


def build_prompt(
    template: str,
    transaction: HttpTransaction,
    features: object,
    candidates: list[Finding],
    context: list[str] | None = None,
) -> str:
    feature_view = _redact_features(
        asdict(features)
        if is_dataclass(features) and not isinstance(features, type)
        else features
    )
    knowledge = "\n---\n".join(context or []) or "(no knowledge-base context)"
    return (
        template.replace(
            "{{transaction}}", json.dumps(redacted_view(transaction), indent=2)
        )
        .replace("{{features}}", json.dumps(feature_view, indent=2))
        .replace(
            "{{candidates}}",
            json.dumps([c.model_dump(mode="json") for c in candidates], indent=2),
        )
        .replace("{{context}}", knowledge)
    )


def parse_findings(text: str, allowed_cwes: set[str]) -> list[Finding]:
    """Parse ``{"findings": [...]}``; reject anything outside the family scope."""
    cleaned = CODE_FENCE.sub("", text.strip())
    try:
        payload = json.loads(cleaned)
    except ValueError as exc:
        raise LlmOutputError("Model output is not JSON.") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise LlmOutputError("Model output must be an object with a findings list.")
    try:
        findings = [Finding.model_validate(item) for item in payload["findings"]]
    except ValidationError as exc:
        raise LlmOutputError("Model finding does not match the schema.") from exc
    for finding in findings:
        if finding.cwe not in allowed_cwes:
            raise LlmOutputError(f"Model returned out-of-scope CWE {finding.cwe!r}.")
        if not finding.evidence:
            raise LlmOutputError("Model finding has no evidence.")
    return findings


class LlmReviewer:
    def __init__(
        self,
        llm_client: LLMClient,
        prompt_name: str,
        allowed_cwes: set[str],
        retriever: Retriever | None = None,
        top_k: int = 4,
    ):
        self.llm_client = llm_client
        self.template = load_prompt(prompt_name)
        self.allowed_cwes = allowed_cwes
        self.retriever = retriever
        self.top_k = top_k

    def review(
        self,
        transaction: HttpTransaction,
        features: object,
        candidates: list[Finding],
        rag_query: str = "",
    ) -> list[Finding]:
        context: list[str] = []
        if self.retriever and rag_query:
            try:
                context = self.retriever.retrieve(rag_query, self.top_k)
            except Exception as exc:
                raise AnalysisError("Knowledge-base retrieval failed.") from exc
        prompt = build_prompt(self.template, transaction, features, candidates, context)
        try:
            answer = self.llm_client.generate(prompt)
        except Exception as exc:
            raise AnalysisError("LLM provider call failed.") from exc
        return parse_findings(answer, self.allowed_cwes)

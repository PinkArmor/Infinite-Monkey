"""Optional LLM review step: build a family-scoped prompt and parse the answer.

The model receives a redacted, truncated view of the transaction plus the passive
features, candidate findings and (when a Retriever is injected) knowledge-base
context, and must answer with JSON matching ``Finding``. Malformed output raises
``LlmOutputError``; it is never turned into ``[]``.

Grounding: every finding must use one of the family's weakness names and a CWE in
its scope, and every evidence location must name something that exists in the
transaction (an extracted input, a request/response header, or a fixed request or
response region). This rejects invented parameters before they reach a Finding.
"""

import json
import re
from dataclasses import asdict, is_dataclass
from pathlib import Path

from pydantic import BaseModel, ValidationError

from app.domain.errors import AnalysisError
from app.domain.interfaces.llm_client import LLMClient, LLMClientError
from app.domain.interfaces.retriever import Retriever
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.http import InputValue, extract_inputs
from app.infrastructure.analyzers.common.redaction import (
    redact_body,
    redact_features,
    redact_headers,
    redact_mapping,
    redact_url,
)

PROMPT_DIR = Path(__file__).resolve().parents[3] / "prompts"
MAX_BODY_CHARS = 4000
CODE_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$")


# Request/response regions a finding may cite besides concrete inputs/headers.
FIXED_LOCATIONS = {
    "url",
    "path",
    "request.url",
    "request.path",
    "request.method",
    "request.body",
    "request.headers",
    "response.status",
    "response.status_code",
    "response.headers",
    "response.body",
}
INPUT_PREFIXES = ("parameter.", "query.", "body.", "cookie.")


class LlmOutputError(AnalysisError):
    """The model answered, but not with valid, grounded findings JSON."""


class FindingsAnswer(BaseModel):
    findings: list[Finding]


# JSON schema handed to providers that support constrained output (Ollama format).
FINDINGS_SCHEMA = FindingsAnswer.model_json_schema()


class Grounding:
    """Locations that exist in one transaction, for checking model evidence."""

    def __init__(self, transaction: HttpTransaction, inputs: list[InputValue]):
        self.locations = {loc.lower() for loc in FIXED_LOCATIONS}
        self.locations.update(
            f"request.headers.{name.lower()}" for name in transaction.request.headers
        )
        self.locations.update(
            f"response.headers.{name.lower()}" for name in transaction.response.headers
        )
        # Inputs are matched by name: parameter.id, query.id and body.id may all
        # describe the same Montoya parameter.
        self.input_names = {
            item.location.split(".", 1)[1].lower() for item in inputs
        } | {item.name.lower() for item in inputs}

    def contains(self, location: str) -> bool:
        loc = location.strip().lower()
        if loc in self.locations:
            return True
        if loc.startswith(("response.body", "request.body")):
            return True  # e.g. response.body.otp: a field inside a cited region
        prefix = next((p for p in INPUT_PREFIXES if loc.startswith(p)), None)
        if prefix is None:
            return False
        name = loc[len(prefix) :]
        return any(
            name == known
            or known.startswith((f"{name}.", f"{name}["))
            or name.startswith((f"{known}.", f"{known}["))
            for known in self.input_names
        )


def load_prompt(name: str) -> str:
    return (PROMPT_DIR / name).read_text(encoding="utf-8")


def _truncate(text: str | None) -> str | None:
    if text is None or len(text) <= MAX_BODY_CHARS:
        return text
    return text[:MAX_BODY_CHARS] + f"... [truncated {len(text) - MAX_BODY_CHARS}]"


def redacted_view(transaction: HttpTransaction) -> dict:
    """Transaction view for the prompt; secrets masked, large bodies cut."""
    request = transaction.request
    response = transaction.response
    return {
        "request": {
            "method": request.method,
            "url": redact_url(request.url),
            "headers": redact_headers(request.headers),
            "parameters": redact_mapping(request.parameters),
            "body": _truncate(redact_body(request.body)),
        },
        "response": {
            "status_code": response.status_code,
            "headers": redact_headers(response.headers),
            "body": _truncate(redact_body(response.body)),
        },
    }


def build_prompt(
    template: str,
    transaction: HttpTransaction,
    features: object,
    candidates: list[Finding],
    context: list[str] | None = None,
    weaknesses: set[str] | None = None,
) -> str:
    feature_view = redact_features(
        asdict(features)
        if is_dataclass(features) and not isinstance(features, type)
        else features
    )
    knowledge = "\n---\n".join(context or []) or "(no knowledge-base context)"
    return (
        template.replace("{{weaknesses}}", json.dumps(sorted(weaknesses or [])))
        .replace("{{transaction}}", json.dumps(redacted_view(transaction), indent=2))
        .replace("{{features}}", json.dumps(feature_view, indent=2))
        .replace(
            "{{candidates}}",
            json.dumps(
                redact_features([c.model_dump(mode="json") for c in candidates]),
                indent=2,
            ),
        )
        .replace("{{context}}", knowledge)
    )


def parse_findings(
    text: str,
    allowed_cwes: set[str],
    allowed_weaknesses: set[str] | None = None,
    grounding: Grounding | None = None,
) -> list[Finding]:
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
        weaknesses = allowed_weaknesses
        if weaknesses is not None and finding.weakness not in weaknesses:
            raise LlmOutputError("Model returned an unknown weakness name.")
        if grounding is not None:
            for item in finding.evidence:
                if not grounding.contains(item.location):
                    raise LlmOutputError(
                        "Model evidence cites a location absent from the transaction."
                    )
    return findings


class LlmReviewer:
    def __init__(
        self,
        llm_client: LLMClient,
        prompt_name: str,
        allowed_cwes: set[str],
        retriever: Retriever | None = None,
        top_k: int = 5,
        weaknesses: set[str] | None = None,
    ):
        self.llm_client = llm_client
        self.template = load_prompt(prompt_name)
        self.allowed_cwes = allowed_cwes
        self.weaknesses = weaknesses
        self.retriever = retriever
        self.top_k = top_k

    def review(
        self,
        transaction: HttpTransaction,
        features: object,
        candidates: list[Finding],
        rag_query: str = "",
        inputs: list[InputValue] | None = None,
    ) -> list[Finding]:
        context: list[str] = []
        if self.retriever and rag_query:
            try:
                context = self.retriever.retrieve(rag_query, self.top_k)
            except Exception as exc:
                raise AnalysisError("Knowledge-base retrieval failed.") from exc
        prompt = build_prompt(
            self.template, transaction, features, candidates, context, self.weaknesses
        )
        try:
            answer = self.llm_client.generate(prompt)
        except LLMClientError:
            raise  # typed provider failure: the API maps it to a MODEL_* code
        except Exception as exc:
            raise AnalysisError("LLM provider call failed.") from exc
        grounding = Grounding(
            transaction, inputs if inputs is not None else extract_inputs(transaction)
        )
        return parse_findings(answer, self.allowed_cwes, self.weaknesses, grounding)

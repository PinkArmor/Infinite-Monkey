"""Grounded output parsing and analysis orchestration for JWT and OAuth RAG."""

from __future__ import annotations

from app.domain.models.http_transaction import HttpTransaction
from app.rag.auth_output import (
    AuthHypothesis,
    AuthModelOutput,
    AuthOutputError,
    parse_authentication_output,
)
from app.rag.jwt_oauth_prompt import build_jwt_oauth_prompt
from app.rag.jwt_oauth_query import (
    build_jwt_oauth_observation,
    has_jwt_oauth_signal,
)
from app.rag.jwt_oauth_retrieval import JwtOauthRetrievalService

JwtOauthOutputError = AuthOutputError
JwtOauthHypothesis = AuthHypothesis
JwtOauthModelOutput = AuthModelOutput

_ABSTAIN = "This request does not show a JWT or OAuth authentication flow."
_UNSUPPORTED = "No retrieved JWT or OAuth mechanism is supported by this observation."


def parse_jwt_oauth_output(
    text: str, observation: str, categories: set[str]
) -> AuthModelOutput:
    return parse_authentication_output(text, observation, categories)


class JwtOauthAnalysisService:
    """One Ollama call grounded in top-k retrieved JWT/OAuth logic notes."""

    def __init__(self, retrieval: JwtOauthRetrievalService, model=None):
        self._retrieval = retrieval
        self._model = model

    def analyze(self, transaction: HttpTransaction) -> dict:
        observation = build_jwt_oauth_observation(transaction)
        hits = self._retrieval.retrieve(transaction)
        if not has_jwt_oauth_signal(observation):
            return _response(observation, AuthModelOutput(_ABSTAIN, ()), hits)
        prompt, schema = build_jwt_oauth_prompt(observation, hits)
        hypotheses = schema["properties"]["hypotheses"]
        if hypotheses["maxItems"] == 0:
            return _response(observation, AuthModelOutput(_UNSUPPORTED, ()), hits)
        allowed = set(hypotheses["items"]["properties"]["type"].get("enum", []))
        generated = self._client().generate_structured(prompt, schema)
        parsed = parse_jwt_oauth_output(generated.text, observation, allowed)
        return _response(observation, parsed, hits)

    def _client(self):
        if self._model is None:
            from app.infrastructure.llm.ollama_client import OllamaClient
            from app.infrastructure.llm.ollama_config import OllamaConfig

            self._model = OllamaClient(OllamaConfig.from_env())
        return self._model


def _response(observation: str, parsed: AuthModelOutput, hits) -> dict:
    return {
        "category": "jwt_oauth",
        "observed": observation,
        "endpoint_function": parsed.endpoint_function,
        "hypotheses": [
            {
                "type": item.type,
                "reason": item.reason,
                "evidence": list(item.evidence),
                "missing_information": list(item.missing_information),
                "recommended_checks": list(item.recommended_checks),
            }
            for item in parsed.hypotheses
        ],
        "retrieved_sources": [
            {
                "logic_id": hit.logic_id,
                "category": hit.category,
                "source_url": hit.source_url,
                "score": hit.score,
            }
            for hit in hits
        ],
        "needs_verification": True,
    }

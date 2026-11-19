from app.domain.models.http_transaction import HttpTransaction
from app.rag.auth_output import AuthModelOutput, parse_authentication_output
from app.rag.auth_prompt import build_authentication_prompt
from app.rag.auth_query import build_observation_query
from app.rag.auth_retrieval import AuthenticationRetrievalService

_ABSTAIN = "This request does not show an authentication action."
_UNSUPPORTED = "No retrieved mechanism is supported by this observation."
_AUTH_MARKERS = (
    "login",
    "logout",
    "password",
    "session",
    "signin",
    "signup",
    "register",
    "reset",
    "otp",
    "mfa",
    "token",
    "username",
    "set-cookie",
    "disagree",
    "body fields:",
    "request fields:",
    "response fields:",
    "verified",
    "amount",
    "ispublic",
    "remember",
    "new_email",
)


class AuthenticationAnalysisService:
    """One Ollama call on top of the existing retrieval service."""

    def __init__(self, retrieval: AuthenticationRetrievalService, model=None):
        self._retrieval = retrieval
        self._model = model

    def analyze(self, transaction: HttpTransaction) -> dict:
        observation = build_observation_query(transaction)
        hits = self._retrieval.retrieve(transaction)
        if not _authentication_signal(observation):
            return _response(observation, AuthModelOutput(_ABSTAIN, ()), hits)
        prompt, schema = build_authentication_prompt(observation, hits)
        hypotheses = schema["properties"]["hypotheses"]
        if hypotheses["maxItems"] == 0:
            return _response(observation, AuthModelOutput(_UNSUPPORTED, ()), hits)
        allowed = set(hypotheses["items"]["properties"]["type"].get("enum", []))
        generated = self._client().generate_structured(prompt, schema)
        parsed = parse_authentication_output(generated.text, observation, allowed)
        return _response(observation, parsed, hits)

    def _client(self):
        if self._model is None:
            from app.infrastructure.llm.ollama_client import OllamaClient
            from app.infrastructure.llm.ollama_config import OllamaConfig

            self._model = OllamaClient(OllamaConfig.from_env())
        return self._model


def _authentication_signal(observation: str) -> bool:
    text = observation.lower()
    return any(marker in text for marker in _AUTH_MARKERS)


def _response(observation: str, parsed: AuthModelOutput, hits) -> dict:
    return {
        "category": "authentication",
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

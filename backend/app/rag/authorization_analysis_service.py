from app.domain.models.http_transaction import HttpTransaction
from app.rag.authorization_output import (
    AuthorizationModelOutput,
    parse_authorization_output,
)
from app.rag.authorization_prompt import build_authorization_prompt
from app.rag.authorization_query import (
    build_authorization_observation,
    has_object_boundary,
)
from app.rag.authorization_retrieval import AuthorizationRetrievalService

_ABSTAIN = "This request does not show an object boundary."


class AuthorizationAnalysisService:
    """Authorization RAG. Retrieval and generation are separate steps.

    The query builder writes the observation. The embedding model and FAISS
    retrieve notes. Qwen reads that observation plus the retrieved notes,
    reasons about the object boundary, and writes hypotheses. This service
    checks the schema. It does not send a probe. Confirmation is a later step.
    """

    def __init__(self, retrieval: AuthorizationRetrievalService, model=None):
        self._retrieval = retrieval
        self._model = model

    def analyze(self, transaction: HttpTransaction) -> dict:
        observation = build_authorization_observation(transaction)
        hits = self._retrieval.retrieve(transaction)
        if not has_object_boundary(observation):
            return _response(observation, AuthorizationModelOutput(_ABSTAIN, ()), hits)
        prompt, schema = build_authorization_prompt(observation, hits)
        if schema["properties"]["hypotheses"]["maxItems"] == 0:
            return _response(
                observation,
                AuthorizationModelOutput(
                    "No retrieved mechanism matches this object boundary.", ()
                ),
                hits,
            )
        allowed = set(
            schema["properties"]["hypotheses"]["items"]["properties"]["type"]["enum"]
        )
        generated = self._client().generate_structured(prompt, schema)
        parsed = parse_authorization_output(generated.text, observation, allowed)
        return _response(observation, parsed, hits)

    def _client(self):
        if self._model is None:
            from app.infrastructure.llm.ollama_client import OllamaClient
            from app.infrastructure.llm.ollama_config import OllamaConfig

            self._model = OllamaClient(OllamaConfig.from_env())
        return self._model


def _response(observation: str, parsed: AuthorizationModelOutput, hits) -> dict:
    return {
        "category": "authorization",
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
                "mechanism": (hit.text or "")[:280],
            }
            for hit in hits
        ],
        "needs_verification": True,
    }

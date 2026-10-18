"""LLM client and knowledge base for the family analyzers' optional review."""

import os

from app.domain.interfaces.llm_client import LLMClient
from app.infrastructure.analyzers.common.llm_review import FINDINGS_SCHEMA
from app.infrastructure.analyzers.registry import RetrieverSource
from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig
from app.infrastructure.vectorstore.bm25 import knowledge_base_retrievers

REVIEW_MODES = ("none", "llm", "rag")


def ollama_findings_client() -> OllamaClient:
    """Ollama constrained to ``{"findings": [...]}``.

    Also usable as an evaluation factory: ``python -m app.evaluation --llm
    app.infrastructure.llm.family_review:ollama_findings_client``.
    """
    return OllamaClient(OllamaConfig.from_env(), response_schema=FINDINGS_SCHEMA)


def family_review() -> tuple[LLMClient | None, RetrieverSource | None]:
    """Read FAMILY_REVIEW (none | llm | rag); no model call happens here.

    ``rag`` adds the bundled knowledge base, one retriever per family.
    """
    mode = os.getenv("FAMILY_REVIEW", "none").strip()
    if mode not in REVIEW_MODES:
        raise ValueError("FAMILY_REVIEW must be none, llm or rag")
    if mode == "none":
        return None, None
    retrievers = knowledge_base_retrievers() if mode == "rag" else None
    return ollama_findings_client(), retrievers

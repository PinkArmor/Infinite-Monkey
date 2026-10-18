"""LLM clients for the family analyzers' optional review step."""

import os

from app.domain.interfaces.llm_client import LLMClient
from app.infrastructure.analyzers.common.llm_review import FINDINGS_SCHEMA
from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig

REVIEW_MODES = ("none", "llm")


def ollama_findings_client() -> OllamaClient:
    """Ollama constrained to ``{"findings": [...]}``.

    Also usable as an evaluation factory: ``python -m app.evaluation --llm
    app.infrastructure.llm.family_review:ollama_findings_client``.
    """
    return OllamaClient(OllamaConfig.from_env(), response_schema=FINDINGS_SCHEMA)


def family_review_client() -> LLMClient | None:
    """Read FAMILY_REVIEW (none | llm); no model call happens here."""
    mode = os.getenv("FAMILY_REVIEW", "none").strip()
    if mode not in REVIEW_MODES:
        raise ValueError("FAMILY_REVIEW must be none or llm")
    return ollama_findings_client() if mode == "llm" else None

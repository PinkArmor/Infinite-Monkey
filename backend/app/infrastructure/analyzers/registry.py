"""Vulnerability-family analyzers known to the backend and the evaluator.

Each member registers their families here; keys are also the ``family`` value
used by test-case fixtures under ``backend/tests/fixtures/cases/<family>/``.
"""

from collections.abc import Callable

from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.infrastructure.analyzers.access_control.vertical import (
    VerticalAccessControlAnalyzer,
)
from app.infrastructure.analyzers.authentication.mfa import MfaAnalyzer
from app.infrastructure.analyzers.authentication.password_reset import (
    PasswordResetAnalyzer,
)
from app.infrastructure.analyzers.common.family_analyzer import (
    FamilyAnalyzer,
    FamilySuite,
)
from app.infrastructure.analyzers.injection.nosql_injection import (
    NoSqlInjectionAnalyzer,
)
from app.infrastructure.analyzers.injection.sql_injection import SqlInjectionAnalyzer
from app.rag.scope import RAG_FAMILIES

FAMILY_ANALYZERS: dict[str, type[FamilyAnalyzer]] = {
    "sql_injection": SqlInjectionAnalyzer,
    "nosql_injection": NoSqlInjectionAnalyzer,
    "mfa": MfaAnalyzer,
    "password_reset": PasswordResetAnalyzer,
    "vertical_access_control": VerticalAccessControlAnalyzer,
}

# One retriever for every family, or a factory giving each family its own
# (e.g. a knowledge-base retriever scoped to that family's notes).
RetrieverSource = Retriever | Callable[[str], Retriever]


def _retriever_for(source: RetrieverSource | None, family: str) -> Retriever | None:
    if family not in RAG_FAMILIES:
        return None
    if source is None or isinstance(source, Retriever):
        return source
    return source(family)


def build_family_analyzers(
    families: list[str] | None = None,
    llm_client: LLMClient | None = None,
    retriever: RetrieverSource | None = None,
) -> dict[str, FamilyAnalyzer]:
    """Instantiate the selected families (all when ``families`` is None)."""
    names = list(FAMILY_ANALYZERS) if families is None else families
    unknown = sorted(set(names) - set(FAMILY_ANALYZERS))
    if unknown:
        raise ValueError(f"Unknown analyzer family: {', '.join(unknown)}")
    return {
        name: FAMILY_ANALYZERS[name](llm_client, _retriever_for(retriever, name))
        for name in names
    }


def build_family_suite(
    families: list[str] | None = None,
    llm_client: LLMClient | None = None,
    retriever: RetrieverSource | None = None,
) -> FamilySuite:
    """All selected families behind one Analyzer sharing a per-request context."""
    return FamilySuite(
        list(build_family_analyzers(families, llm_client, retriever).values())
    )

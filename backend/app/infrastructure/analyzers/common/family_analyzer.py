from abc import abstractmethod
from functools import partial
from typing import ClassVar

from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.finding import Evidence, Finding
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.http import Marker
from app.infrastructure.analyzers.common.llm_review import LlmReviewer
from app.infrastructure.analyzers.composite_analyzer import run_isolated


def marker_evidence(markers: list[Marker], prefix: str) -> list[Evidence]:
    return [
        Evidence(location=m.location, description=f"{prefix} [{m.kind}]: {m.excerpt}")
        for m in markers
    ]


class FamilyAnalyzer[F](Analyzer):
    """Template for one vulnerability family: features → rules → optional LLM/RAG.

    ``F`` is the family's feature dataclass. Without an ``LLMClient`` the analyzer
    is deterministic and returns the passive rule findings. With one, relevant
    transactions are reviewed by the model, whose validated answer replaces the
    rule candidates. A ``Retriever`` adds knowledge-base context to that prompt.
    """

    prompt_name: ClassVar[str]
    allowed_cwes: ClassVar[set[str]]
    rag_topic: ClassVar[str]

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        retriever: Retriever | None = None,
    ):
        if retriever and not llm_client:
            raise ValueError("A retriever requires an LLM client.")
        self.reviewer = (
            LlmReviewer(llm_client, self.prompt_name, self.allowed_cwes, retriever)
            if llm_client
            else None
        )

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return self.analyze_context(TransactionContext(transaction))

    def analyze_context(self, context: TransactionContext) -> list[Finding]:
        features = self.extract(context)
        findings = self.rule_findings(features)
        if self.reviewer and self.is_relevant(features):
            query = " ".join([self.rag_topic, *(f.weakness for f in findings)])
            return self.reviewer.review(context.transaction, features, findings, query)
        return findings

    @abstractmethod
    def extract(self, context: TransactionContext) -> F:
        """Return this family's passive features (use ``context`` caches)."""

    @abstractmethod
    def rule_findings(self, features: F) -> list[Finding]:
        """Deterministic findings from the extracted features."""

    @abstractmethod
    def is_relevant(self, features: F) -> bool:
        """Whether the transaction is worth an LLM call for this family."""


class FamilySuite(Analyzer):
    """Run family analyzers over one shared ``TransactionContext``.

    A failing family yields an "Analysis incomplete" finding; the rest still run.
    """

    def __init__(self, analyzers: list[FamilyAnalyzer]):
        self.analyzers = analyzers

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        context = TransactionContext(transaction)
        return run_isolated(
            [
                (type(a).__name__, partial(a.analyze_context, context))
                for a in self.analyzers
            ]
        )

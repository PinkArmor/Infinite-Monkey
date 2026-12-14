from abc import abstractmethod
from functools import partial
from typing import ClassVar

from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.finding import Evidence, Finding
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.http import InputValue, Marker
from app.infrastructure.analyzers.common.llm_review import LlmOutputError, LlmReviewer
from app.infrastructure.analyzers.composite_analyzer import (
    review_rejected_finding,
    run_isolated,
)

# Rule findings rest on deterministic evidence (a leaked code, a DBMS error
# after a payload, a role value the client chose); the model may re-word them or
# add its own, but may not silently drop them.
#
# This used to be 0.7, which let the review stage delete anything below that.
# On the independent lab set of 2026-11-28 only 5 of 24 rule findings sat at or
# above 0.7, and at qwen3.5:2b the review dropped true positives (sql_injection
# fell from F1 0.29 to 0.00) without removing a single false positive. Until a
# model is shown to improve precision on that set, deletion is not granted.
KEEP_RULE_CONFIDENCE = 0.0


def marker_evidence(markers: list[Marker], prefix: str) -> list[Evidence]:
    return [
        Evidence(location=m.location, description=f"{prefix} [{m.kind}]: {m.excerpt}")
        for m in markers
    ]


def input_evidence(items: list[InputValue], what: str) -> list[Evidence]:
    return [
        Evidence(location=i.location, description=f"{what}: {i.name}={i.value[:60]}")
        for i in items
    ]


def keep_strong_rule_findings(
    rule: list[Finding], reviewed: list[Finding]
) -> list[Finding]:
    """Model findings plus high-confidence rule findings the model left out."""
    kept = {f.weakness for f in reviewed}
    return reviewed + [
        f
        for f in rule
        if f.confidence >= KEEP_RULE_CONFIDENCE and f.weakness not in kept
    ]


class FamilyAnalyzer[F](Analyzer):
    """Template for one vulnerability family: features → rules → optional LLM/RAG.

    ``F`` is the family's feature dataclass. Without an ``LLMClient`` the analyzer
    is deterministic and returns the passive rule findings. With one, relevant
    transactions are reviewed by the model, whose validated answer replaces the
    rule candidates. A ``Retriever`` adds knowledge-base context to that prompt.

    ``weaknesses`` lists every weakness name the family may report; the model must
    pick from it so results stay comparable with labelled test cases.
    """

    prompt_name: ClassVar[str]
    allowed_cwes: ClassVar[set[str]]
    weaknesses: ClassVar[set[str]]
    rag_topic: ClassVar[str]

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        retriever: Retriever | None = None,
    ):
        if retriever and not llm_client:
            raise ValueError("A retriever requires an LLM client.")
        self.reviewer = (
            LlmReviewer(
                llm_client,
                self.prompt_name,
                self.allowed_cwes,
                retriever,
                weaknesses=self.weaknesses,
            )
            if llm_client
            else None
        )

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return self.analyze_context(TransactionContext(transaction))

    def analyze_context(self, context: TransactionContext) -> list[Finding]:
        features = self.extract(context)
        findings = self.rule_findings(features)
        if self.reviewer and self.is_relevant(features):
            try:
                reviewed = self.reviewer.review(
                    context.transaction,
                    features,
                    findings,
                    self.rag_query(features, findings),
                    context.inputs,
                )
            except LlmOutputError as exc:
                return [*findings, review_rejected_finding(type(self).__name__, exc)]
            return keep_strong_rule_findings(findings, reviewed)
        return findings

    def rag_query(self, features: F, findings: list[Finding]) -> str:
        """What the knowledge base is asked for this transaction.

        Rule findings name the exact issue; the generic topic is a fallback so it
        does not pull unrelated notes ahead of the specific ones. A family adds
        what it observed when that tells notes of the same weakness apart.
        """
        return " ".join(f.weakness for f in findings) or self.rag_topic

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

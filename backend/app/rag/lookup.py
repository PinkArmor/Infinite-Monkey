"""Knowledge notes for one analysed transaction, returned next to its findings.

The same retrieval the optional model review uses, without the model: the query a
family analyzer builds from the transaction is looked up in that family's notes, and
the ranked sections come back with their public source. A tester reads the mechanism,
the trigger conditions and the confirmation step of what the rules reported.
"""

from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.knowledge import KnowledgeNote
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.family_analyzer import FamilyAnalyzer
from app.rag.bm25 import ScoredChunk, configured_index
from app.rag.scope import RAG_FAMILIES

TOP_K = 5


class KnowledgeLookup:
    def __init__(self, analyzers: dict[str, FamilyAnalyzer], index=None):
        self.analyzers = analyzers
        self._index = index

    @property
    def index(self):
        # Built on first use: the dense index loads an embedding model.
        if self._index is None:
            self._index = configured_index()
        return self._index

    @property
    def retriever(self) -> str:
        return self.index.name

    def for_transaction(
        self, family: str, transaction: HttpTransaction, findings: list[Finding]
    ) -> list[KnowledgeNote]:
        """Notes for what the family analyzer saw; none for an unrelated request."""
        analyzer = self.analyzers.get(family)
        if analyzer is None or family not in RAG_FAMILIES:
            return []
        features = analyzer.extract(TransactionContext(transaction))
        if not analyzer.is_relevant(features):
            return []
        reported = [f for f in findings if f.cwe and f.weakness in analyzer.weaknesses]
        return self._search(family, analyzer.rag_query(features, reported))

    def for_findings(self, family: str, findings: list[Finding]) -> list[KnowledgeNote]:
        """Notes for findings that carry their own weakness names (probe, sequence)."""
        if family not in RAG_FAMILIES:
            return []
        return self._search(family, " ".join(f.weakness for f in findings if f.cwe))

    def _search(self, family: str, query: str) -> list[KnowledgeNote]:
        if not query.strip():
            return []
        return [_note(hit) for hit in self.index.search(query, TOP_K, family)]


def _note(hit: ScoredChunk) -> KnowledgeNote:
    chunk = hit.chunk
    return KnowledgeNote(
        logic_id=chunk.id,
        category=f"{chunk.title}: {chunk.heading}",
        source_url=chunk.sources[0] if chunk.sources else "",
        score=round(hit.score, 4),
        mechanism=chunk.text,
    )

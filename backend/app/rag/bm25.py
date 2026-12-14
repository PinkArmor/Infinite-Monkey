"""Lexical BM25 retriever over the family knowledge base.

Pure Python, offline and deterministic. The configured factory can also select
the optional dense/hybrid implementation behind the same ``Retriever`` port.
"""

import math
import os
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

from app.domain.interfaces.retriever import Retriever
from app.rag.knowledge import KnowledgeChunk, load_corpus

# Keep "$ne", "x-forwarded-host", "2fa" and "cwe-640" as single tokens.
TOKEN = re.compile(r"\$?[a-z0-9]+(?:[-_][a-z0-9]+)*")
STOPWORDS = frozenset(
    "a an and are as at be by can for from has if in into is it its may must no "
    "not of on one only or so such that the their then there these this to was "
    "when which with without".split()
)


def _stem(token: str) -> str:
    """Fold simple plurals so "codes"/"code" and "URLs"/"URL" match."""
    if len(token) > 3 and token.endswith("s") and not token.endswith(("ss", "us")):
        return token[:-1]
    return token


def tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for token in TOKEN.findall(text.lower()):
        if token in STOPWORDS:
            continue
        tokens.append(_stem(token))
        # Also index the parts of hyphenated words: "x-forwarded-host" -> host.
        if "-" in token or "_" in token:
            tokens.extend(
                _stem(p) for p in re.split(r"[-_]", token) if p not in STOPWORDS
            )
    return tokens


@dataclass(frozen=True)
class ScoredChunk:
    chunk: KnowledgeChunk
    score: float


class Bm25Index:
    """Okapi BM25 over chunk title + heading + text."""

    name = "bm25"

    def __init__(self, chunks: list[KnowledgeChunk], k1: float = 1.5, b: float = 0.75):
        self.chunks = chunks
        self.k1, self.b = k1, b
        self._scoped: dict[str, Bm25Index] = {}
        self.docs = [
            Counter(tokenize(f"{c.title} {c.heading} {c.heading} {c.text}"))
            for c in chunks
        ]
        self.lengths = [sum(doc.values()) for doc in self.docs]
        self.avg_length = (sum(self.lengths) / len(self.lengths)) if chunks else 0.0
        frequency: Counter[str] = Counter()
        for doc in self.docs:
            frequency.update(doc.keys())
        total = len(chunks)
        self.idf = {
            term: math.log(1 + (total - n + 0.5) / (n + 0.5))
            for term, n in frequency.items()
        }

    def scoped(self, family: str) -> "Bm25Index":
        """Index over one family's chunks, with IDF computed inside the family.

        Words every note of a family shares ("reset", "mfa") then carry little
        weight, so the specific terms of a query decide the ranking.
        """
        if family not in self._scoped:
            self._scoped[family] = Bm25Index(
                [c for c in self.chunks if c.family == family], self.k1, self.b
            )
        return self._scoped[family]

    def search(
        self, query: str, top_k: int = 5, family: str | None = None
    ) -> list[ScoredChunk]:
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        if family is not None:
            return self.scoped(family).search(query, top_k)
        terms = set(tokenize(query))
        results: list[ScoredChunk] = []
        for chunk, doc, length in zip(self.chunks, self.docs, self.lengths):
            score = 0.0
            for term in terms & doc.keys():
                tf = doc[term]
                norm = tf + self.k1 * (1 - self.b + self.b * length / self.avg_length)
                score += self.idf[term] * tf * (self.k1 + 1) / norm
            if score > 0:
                results.append(ScoredChunk(chunk, score))
        # Ties broken by corpus order so results are reproducible.
        results.sort(key=lambda r: -r.score)
        return results[:top_k]


class Bm25Retriever(Retriever):
    """``Retriever`` port over one family's slice of the knowledge base."""

    def __init__(self, index, family: str | None = None):
        self.index = index
        self.family = family

    def retrieve(self, query: str, top_k: int = 5) -> list[str]:
        return [r.chunk.render() for r in self.index.search(query, top_k, self.family)]


@lru_cache(maxsize=1)
def knowledge_base_index() -> Bm25Index:
    """The bundled corpus, loaded once per process."""
    return Bm25Index(load_corpus())


def configured_index(backend: str | None = None):
    backend = backend if backend is not None else os.getenv("RAG_RETRIEVER", "bm25")
    if backend == "bm25":
        return knowledge_base_index()
    if backend in {"dense", "hybrid"}:
        from app.rag.dense import HybridIndex, dense_index

        dense = dense_index()
        return dense if backend == "dense" else HybridIndex(dense)
    raise ValueError("RAG_RETRIEVER must be bm25, dense or hybrid")


def knowledge_base_retrievers() -> Callable[[str], Retriever]:
    """Factory: family key -> retriever scoped to that family's notes.

    Also usable from the evaluator: ``--retriever
    app.rag.bm25:knowledge_base_retrievers``.
    """
    index = configured_index()
    return lambda family: Bm25Retriever(index, family)

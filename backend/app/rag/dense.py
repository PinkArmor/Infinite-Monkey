"""CPU BGE embeddings and family-isolated FAISS indexes for Tài's RAG notes.

Prepare model files explicitly with ``python -m app.rag.dense --prepare``.
Normal retrieval loads cached files only and never downloads a model.
"""

import argparse
import os
from functools import lru_cache
from pathlib import Path

try:
    import faiss
    import numpy as np
except ImportError as exc:
    raise ImportError(
        "Install backend/requirements-rag.txt for dense retrieval"
    ) from exc

from app.rag.bm25 import Bm25Index, ScoredChunk
from app.rag.knowledge import KnowledgeChunk, load_corpus
from app.rag.scope import RAG_FAMILIES

MODEL = "BAAI/bge-small-en-v1.5"
DEFAULT_CACHE = Path.home() / ".cache" / "infinite-monkey" / "embeddings"


def embedding_model(*, local_only: bool = True):
    from fastembed import TextEmbedding

    return TextEmbedding(
        model_name=MODEL,
        cache_dir=os.getenv("RAG_EMBEDDING_CACHE", str(DEFAULT_CACHE)),
        local_files_only=local_only,
        threads=2,
        providers=["CPUExecutionProvider"],
    )


def normalized(vectors, count: int):
    matrix = np.array(list(vectors), dtype="float32", order="C")
    if (
        matrix.ndim != 2
        or matrix.shape[0] != count
        or matrix.shape[1] == 0
        or not np.isfinite(matrix).all()
        or (np.linalg.norm(matrix, axis=1) == 0).any()
    ):
        raise ValueError("Embedding model returned invalid vectors")
    faiss.normalize_L2(matrix)
    return matrix


class DenseIndex:
    name = "dense"

    def __init__(self, chunks: list[KnowledgeChunk], encoder=None):
        self.chunks = [c for c in chunks if c.family in RAG_FAMILIES]
        self.encoder = encoder
        self.indexes = {}
        if not self.chunks:
            return
        self.encoder = encoder if encoder is not None else embedding_model()
        vectors = normalized(
            self.encoder.passage_embed(
                [f"{c.title}. {c.heading}. {c.text}" for c in self.chunks], batch_size=8
            ),
            len(self.chunks),
        )
        self.dimension = vectors.shape[1]
        for family in sorted(RAG_FAMILIES):
            positions = [i for i, c in enumerate(self.chunks) if c.family == family]
            if positions:
                index = faiss.IndexFlatIP(self.dimension)
                index.add(vectors[positions])
                self.indexes[family] = (index, positions)

    def search(self, query: str, top_k: int = 5, family: str | None = None):
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        # A family is mandatory: no cross-family search or query embedding occurs.
        if not query.strip() or family not in self.indexes:
            return []
        vector = normalized(self.encoder.query_embed(query), 1)
        if vector.shape[1] != self.dimension:
            raise ValueError("Query embedding dimension does not match the corpus")
        index, positions = self.indexes[family]
        scores, ids = index.search(vector, len(positions))
        ranked = sorted(
            [
                (float(score), positions[int(i)])
                for score, i in zip(scores[0], ids[0])
                if i >= 0 and score > 0
            ],
            key=lambda pair: (-pair[0], pair[1]),
        )
        return [ScoredChunk(self.chunks[i], score) for score, i in ranked[:top_k]]


class HybridIndex:
    """Reciprocal-rank fusion; lexical and dense scores are never added directly."""

    name = "hybrid"

    def __init__(self, dense: DenseIndex):
        self.chunks = dense.chunks
        self.dense = dense
        self.lexical = Bm25Index(self.chunks)

    def search(self, query: str, top_k: int = 5, family: str | None = None):
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        if not self.chunks or family not in RAG_FAMILIES or not query.strip():
            return []
        scores = {}
        chunks = {}
        for matches in (
            self.lexical.search(query, len(self.chunks), family),
            self.dense.search(query, len(self.chunks), family),
        ):
            for rank, match in enumerate(matches, start=1):
                key = match.chunk.id
                scores[key] = scores.get(key, 0.0) + 1 / (60 + rank)
                chunks[key] = match.chunk
        ordered = sorted(scores, key=lambda key: (-scores[key], key))[:top_k]
        return [ScoredChunk(chunks[key], scores[key]) for key in ordered]


@lru_cache(maxsize=1)
def dense_index() -> DenseIndex:
    return DenseIndex(load_corpus())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.rag.dense")
    parser.add_argument("--prepare", action="store_true", required=True)
    parser.parse_args(argv)
    embedding_model(local_only=False)
    print(f"Prepared {MODEL}; subsequent retrieval uses cached CPU model files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

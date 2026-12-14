import os

import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("faiss")

from app.rag.bm25 import configured_index, knowledge_base_retrievers  # noqa: E402
from app.rag.dense import (  # noqa: E402
    DenseIndex,
    HybridIndex,
    embedding_model,
    normalized,
)
from app.rag.knowledge import KnowledgeChunk  # noqa: E402


def chunk(id, family, text):
    return KnowledgeChunk(
        id, family, "Security", "Logic", text, ("https://example.test",)
    )


class Encoder:
    def __init__(self):
        self.queries = []

    def passage_embed(self, documents, **kwargs):
        return [[3, 0] if "alpha" in text else [0, 2] for text in documents]

    def query_embed(self, query):
        self.queries.append(query)
        return [[6, 0]]


def index():
    return DenseIndex(
        [
            chunk("m1", "mfa", "alpha code"),
            chunk("m2", "mfa", "beta session"),
            chunk("r1", "password_reset", "alpha reset"),
            chunk("x1", "xss", "alpha script"),
        ],
        Encoder(),
    )


def test_dense_cosine_ranking_is_scoped_before_search():
    dense = index()
    assert dense.dimension == 2
    result = dense.search("code", 5, "mfa")
    assert [r.chunk.id for r in result] == ["m1"]
    assert result[0].score == pytest.approx(1)
    assert [r.chunk.id for r in dense.search("reset", 1, "password_reset")] == ["r1"]
    before = len(dense.encoder.queries)
    # A family outside the knowledge base is neither indexed nor embedded.
    assert dense.search("script", 1, "xss") == []
    assert dense.search("cross family", 1) == []
    assert dense.search(" ", 1, "mfa") == []
    assert len(dense.encoder.queries) == before


@pytest.mark.parametrize("vectors", [[[0, 0]], [[float("nan"), 1]], [[1, 0], [0, 1]]])
def test_invalid_embeddings_fail_instead_of_silently_falling_back(vectors):
    with pytest.raises(ValueError):
        normalized(vectors, 1)


def test_query_dimension_and_top_k_are_checked():
    dense = index()
    dense.encoder.query_embed = lambda query: [[1, 0, 1]]
    with pytest.raises(ValueError, match="dimension"):
        dense.search("code", 1, "mfa")
    with pytest.raises(ValueError, match="top_k"):
        dense.search("code", 0, "mfa")


def test_hybrid_deduplicates_and_keeps_families_isolated():
    hybrid = HybridIndex(index())
    results = hybrid.search("alpha", 5, "mfa")
    assert len({r.chunk.id for r in results}) == len(results)
    assert all(r.chunk.family == "mfa" for r in results)
    assert results[0].chunk.id == "m1"
    assert hybrid.search("script", 1, "xss") == []
    assert HybridIndex(DenseIndex([])).search("code", 1, "mfa") == []


def test_cached_cpu_model_configuration_never_downloads_by_default(monkeypatch):
    import fastembed

    captured = {}
    monkeypatch.setattr(fastembed, "TextEmbedding", lambda **kw: captured.update(kw))
    embedding_model()
    assert captured["local_files_only"] is True
    assert captured["providers"] == ["CPUExecutionProvider"]


def test_runtime_backend_setting_is_used_without_changing_the_retriever_port(
    monkeypatch,
):
    import app.rag.dense as dense_module

    monkeypatch.setattr(dense_module, "dense_index", index)
    monkeypatch.setenv("RAG_RETRIEVER", "dense")
    retriever = knowledge_base_retrievers()("mfa")
    assert "alpha code" in retriever.retrieve("code", 1)[0]
    monkeypatch.setenv("RAG_RETRIEVER", "typo")
    with pytest.raises(ValueError, match="RAG_RETRIEVER"):
        configured_index()


@pytest.mark.skipif(
    os.getenv("TAI_LIVE_EMBEDDING") != "1", reason="needs cached BGE model"
)
def test_real_cached_bge_model_can_embed_and_retrieve_mfa():
    dense = DenseIndex(
        [
            chunk(
                "mfa-code", "mfa", "OTP verification code is disclosed in the response"
            ),
            chunk("reset-token", "password_reset", "Reset tokens must be single use"),
        ]
    )
    result = dense.search("one time code leak", 1, "mfa")
    assert dense.dimension == 384
    assert result[0].chunk.id == "mfa-code"
    assert np.isfinite(result[0].score)

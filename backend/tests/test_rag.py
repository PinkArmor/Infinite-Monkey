"""Knowledge base ingestion, BM25 retrieval and RAG wiring of family analyzers."""

import json
from pathlib import Path

import pytest

from app.domain.errors import AnalysisError
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.authentication.password_reset import (
    PasswordResetAnalyzer,
)
from app.infrastructure.analyzers.registry import (
    build_family_analyzers,
)
from app.rag import evaluate as retrieval
from app.rag.bm25 import (
    Bm25Index,
    Bm25Retriever,
    knowledge_base_index,
    knowledge_base_retrievers,
    tokenize,
)
from app.rag.knowledge import CorpusError, chunk_document, load_corpus
from app.rag.scope import RAG_FAMILIES

NOTE = """---
family: mfa
title: Test note
sources:
  - https://example.test/source
---

## First heading

Alpha paragraph about one-time codes.

Beta paragraph about sessions.

## Second heading

Gamma paragraph.
"""


def write_note(root: Path, text: str, family: str = "mfa", name: str = "n.md") -> Path:
    folder = root / family
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def test_sections_become_chunks_with_ids_and_sources(tmp_path):
    chunks = load_corpus(write_note(tmp_path, NOTE).parent.parent)
    assert [c.id for c in chunks] == ["mfa/n#first-heading", "mfa/n#second-heading"]
    assert chunks[0].sources == ("https://example.test/source",)
    assert "source: https://example.test/source" in chunks[0].render()


def test_long_sections_split_at_paragraphs(tmp_path):
    path = write_note(tmp_path, NOTE)
    chunks = chunk_document(path, NOTE, max_chars=40)
    assert [c.id for c in chunks][:2] == [
        "mfa/n#first-heading-1",
        "mfa/n#first-heading-2",
    ]
    assert all("\n\n" not in c.text for c in chunks)


def test_one_oversized_paragraph_cannot_exceed_chunk_budget(tmp_path):
    text = NOTE.replace("Gamma paragraph.", "word " * 1000)
    path = write_note(tmp_path, text)
    chunks = chunk_document(path, text, max_chars=80)
    assert all(len(chunk.text) <= 80 for chunk in chunks)
    assert len({chunk.id for chunk in chunks}) == len(chunks)
    with pytest.raises(CorpusError, match="max_chars"):
        chunk_document(path, text, max_chars=0)


@pytest.mark.parametrize(
    ("text", "family", "message"),
    [
        ("## No front matter\n\nx\n", "mfa", "missing front matter"),
        ("---\nfamily: mfa\ntitle: t\n", "mfa", "unterminated"),
        ("---\nfamily: mfa\ntitle: t\n---\n\n## H\n\nx\n", "mfa", "sources"),
        (NOTE, "password_reset", "folder must match"),
        (
            NOTE.replace("## First heading", "intro\n\n## First heading"),
            "mfa",
            "before",
        ),
        (NOTE.replace("Gamma paragraph.", ""), "mfa", "empty section"),
    ],
)
def test_malformed_documents_are_rejected_with_the_file_name(
    tmp_path, text, family, message
):
    write_note(tmp_path, text, family)
    with pytest.raises(CorpusError, match=message):
        load_corpus(tmp_path)


def test_bundled_corpus_covers_every_family():
    families = {c.family for c in load_corpus()}
    assert families == RAG_FAMILIES


def test_tokenizer_keeps_operators_and_hyphenated_headers():
    tokens = tokenize("X-Forwarded-Host with $ne and the 2FA code")
    assert {"x-forwarded-host", "forwarded", "host", "$ne", "2fa", "code"} <= set(
        tokens
    )
    assert "the" not in tokens


def test_top_k_family_scope_and_empty_results():
    index = knowledge_base_index()
    results = index.search("password reset poisoning Host header", 2, "password_reset")
    assert len(results) == 2
    assert all(r.chunk.family == "password_reset" for r in results)
    assert results[0].score >= results[1].score
    assert index.search("zzzz qqqq", 3, "mfa") == []
    with pytest.raises(ValueError):
        index.search("x", 0)


def test_retriever_port_returns_rendered_text():
    retriever = Bm25Retriever(knowledge_base_index(), "mfa")
    texts = retriever.retrieve("session issued before the second factor", 1)
    assert len(texts) == 1 and texts[0].startswith("[MFA / 2FA logic flaws")
    assert Bm25Retriever(Bm25Index([])).retrieve("anything") == []


def test_registry_gives_each_family_its_own_retriever():
    analyzers = build_family_analyzers(
        ["mfa", "password_reset"], FakeLLM(), knowledge_base_retrievers()
    )
    scopes = {name: a.reviewer.retriever.family for name, a in analyzers.items()}
    assert scopes == {"mfa": "mfa", "password_reset": "password_reset"}


@pytest.mark.parametrize("shared_retriever", [False, True])
def test_injection_never_receives_retrieval_even_in_rag_mode(shared_retriever):
    class NeverRetrieve(Retriever):
        def retrieve(self, query: str, top_k: int = 5) -> list[str]:
            raise AssertionError("Injection must not retrieve documents")

    def factory(family):
        assert family in RAG_FAMILIES
        return NeverRetrieve()

    source = NeverRetrieve() if shared_retriever else factory
    analyzers = build_family_analyzers(llm_client=FakeLLM(), retriever=source)
    for name in ("sql_injection", "nosql_injection"):
        assert analyzers[name].reviewer.retriever is None
    for name in RAG_FAMILIES:
        assert analyzers[name].reviewer.retriever is not None


class FakeLLM(LLMClient):
    def __init__(self):
        self.prompts: list[str] = []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return '{"findings": []}'


RESET = HttpTransaction.model_validate(
    json.loads(
        (
            Path(__file__).parent / "fixtures/cases/password_reset/RESET-V002.json"
        ).read_text()
    )["transaction"]
)


def test_rag_context_from_the_matching_note_reaches_the_prompt():
    llm = FakeLLM()
    retriever = knowledge_base_retrievers()("password_reset")
    PasswordResetAnalyzer(llm, retriever).analyze(RESET)
    assert "Password reset poisoning through the Host header" in llm.prompts[0]
    assert "(no knowledge-base context)" not in llm.prompts[0]


def test_retrieval_failure_is_an_error_not_an_empty_context():
    class Broken(Retriever):
        def retrieve(self, query: str, top_k: int = 5) -> list[str]:
            raise OSError("index unavailable")

    with pytest.raises(AnalysisError, match="retrieval"):
        PasswordResetAnalyzer(FakeLLM(), Broken()).analyze(RESET)


def test_plurals_fold_and_family_idf_ignores_shared_words():
    assert tokenize("codes URLs access") == ["code", "url", "access"]
    index = knowledge_base_index()
    top = index.search("MFA code sent in URL", 1, "mfa")[0].chunk
    assert top.id == "mfa/mfa-logic-flaws#codes-in-urls"
    assert all(c.family == "mfa" for c in index.scoped("mfa").chunks)


def test_retrieval_quality_does_not_regress():
    summaries = retrieval.evaluate(retrieval.load_queries())
    assert summaries["all"].hit_at(3) >= 0.95
    assert summaries["all"].mrr >= 0.85
    for family in RAG_FAMILIES:
        assert summaries[family].hit_at(3) >= 0.85, family


def test_evaluation_rejects_unknown_chunk_ids():
    with pytest.raises(ValueError, match="unknown expected"):
        retrieval.evaluate(
            [{"family": "mfa", "kind": "question", "query": "x", "expected": ["nope"]}]
        )


def test_retrieval_cli_prints_the_table(capsys):
    assert retrieval.main([]) == 0
    assert "hit@3" in capsys.readouterr().out


def test_retrieval_report_preserves_query_ranks_and_rejects_overwrite(tmp_path):
    destination = tmp_path / "retrieval.json"
    assert retrieval.main(["--json", str(destination)]) == 0
    report = json.loads(destination.read_text())
    assert report["backend"] == "bm25"
    assert len(report["queries_sha256"]) == 64
    assert report["metrics"]["all"]["queries"] == len(report["rankings"])
    assert all(r["family"] in RAG_FAMILIES for r in report["rankings"])
    with pytest.raises(SystemExit):
        retrieval.main(["--json", str(destination)])

"""Knowledge base ingestion, BM25 retrieval and RAG wiring of family analyzers."""

import json
from pathlib import Path

import pytest

from app.domain.errors import AnalysisError
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.http_transaction import HttpTransaction
from app.domain.weaknesses import (
    INJECTION_CONDITION_ORACLE,
    INJECTION_TIME_ORACLE,
    VERTICAL_CONTROL_BYPASS_PAIR,
    VERTICAL_LOW_PRIVILEGE_ACCESS,
)
from app.infrastructure.analyzers.authentication.password_reset import (
    PasswordResetAnalyzer,
)
from app.infrastructure.analyzers.injection.sql_injection import SqlInjectionAnalyzer
from app.infrastructure.analyzers.registry import (
    FAMILY_ANALYZERS,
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
from app.services.family_probe_service import NOSQLI_BOOLEAN, SQLI_BOOLEAN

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
    assert families == RAG_FAMILIES == set(FAMILY_ANALYZERS)


def test_every_note_has_the_three_sections_and_public_sources():
    by_note: dict[str, list] = {}
    for chunk in load_corpus():
        by_note.setdefault(chunk.note, []).append(chunk)
    assert len(by_note) >= 40
    for note, chunks in by_note.items():
        assert [c.heading for c in chunks] == [
            "Mechanism",
            "Trigger conditions",
            "Confirmation",
        ], note
        assert all(s.startswith("https://") for s in chunks[0].sources), note
        assert len(chunks[0].sources) >= 2, note


# Names reported outside the single-transaction analyzers: by the active probe and by
# the sequence analysis.
OTHER_WEAKNESSES = {
    "sql_injection": {SQLI_BOOLEAN, INJECTION_CONDITION_ORACLE, INJECTION_TIME_ORACLE},
    "nosql_injection": {
        NOSQLI_BOOLEAN,
        INJECTION_CONDITION_ORACLE,
        INJECTION_TIME_ORACLE,
    },
    "vertical_access_control": {
        VERTICAL_CONTROL_BYPASS_PAIR,
        VERTICAL_LOW_PRIVILEGE_ACCESS,
    },
}


def test_every_weakness_a_family_can_report_has_a_note():
    covered: dict[str, set[str]] = {}
    for chunk in load_corpus():
        covered.setdefault(chunk.family, set()).update(chunk.weaknesses)
    for family, analyzer in FAMILY_ANALYZERS.items():
        reportable = analyzer.weaknesses | OTHER_WEAKNESSES.get(family, set())
        assert reportable - covered[family] == set(), family
        # And no note claims a weakness that does not exist.
        assert covered[family] - reportable == set(), family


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
    assert len(texts) == 1 and texts[0].startswith("[Second factor skipped")
    assert "(source: https://portswigger.net/" in texts[0]
    assert Bm25Retriever(Bm25Index([])).retrieve("anything") == []


def test_registry_gives_each_family_its_own_retriever():
    analyzers = build_family_analyzers(
        ["mfa", "password_reset"], FakeLLM(), knowledge_base_retrievers()
    )
    scopes = {name: a.reviewer.retriever.family for name, a in analyzers.items()}
    assert scopes == {"mfa": "mfa", "password_reset": "password_reset"}


def test_every_family_analyzer_retrieves_from_its_own_notes_only():
    # ADR 008: the two injection families of this knowledge base retrieve as well.
    analyzers = build_family_analyzers(
        llm_client=FakeLLM(), retriever=knowledge_base_retrievers()
    )
    assert set(analyzers) == RAG_FAMILIES
    for name, analyzer in analyzers.items():
        assert analyzer.reviewer.retriever.family == name
        texts = analyzer.reviewer.retriever.retrieve(analyzer.rag_topic, 5)
        assert len(texts) == 5, name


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


SQLI = HttpTransaction.model_validate(
    json.loads(
        (
            Path(__file__).parent / "fixtures/cases/sql_injection/SQLI-V001.json"
        ).read_text()
    )["transaction"]
)


def test_sql_query_is_built_from_what_the_transaction_shows():
    class Recording(Retriever):
        def __init__(self):
            self.queries = []

        def retrieve(self, query: str, top_k: int = 5) -> list[str]:
            self.queries.append((query, top_k))
            return knowledge_base_retrievers()("sql_injection").retrieve(query, top_k)

    llm, retriever = FakeLLM(), Recording()
    SqlInjectionAnalyzer(llm, retriever).analyze(SQLI)

    query, top_k = retriever.queries[0]
    assert top_k == 5
    # The rule's weakness name, then payload kinds and the engine named by the error.
    assert query.startswith("SQL Injection (error-based indicator)")
    assert len(query.split()) > len("SQL Injection (error-based indicator)".split())
    assert "Error-based SQL injection (visible database errors)" in llm.prompts[0]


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
    assert top.note == "mfa/code-in-url"
    assert all(c.family == "mfa" for c in index.scoped("mfa").chunks)


def test_retrieval_quality_does_not_regress():
    summaries = retrieval.evaluate(retrieval.load_queries())
    assert len(summaries["all"].results) >= 100
    assert summaries["all"].hit_at(3) >= 0.95
    assert summaries["all"].hit_at(5) >= 0.97
    assert summaries["all"].mrr >= 0.85
    # A rule's own weakness name must always find its note.
    assert summaries["kind:weakness"].hit_at(1) == 1.0
    for family in RAG_FAMILIES:
        assert summaries[family].hit_at(3) >= 0.85, family


def test_run_time_queries_find_the_note_of_the_labelled_weakness():
    cases = retrieval.case_queries()
    summaries = retrieval.evaluate(cases)
    assert {item["family"] for item in cases} == RAG_FAMILIES
    assert summaries["all"].hit_at(5) >= 0.95
    for family in RAG_FAMILIES:
        assert summaries[family].hit_at(3) >= 0.9, family


def test_out_of_scope_transactions_never_reach_the_knowledge_base():
    gate = retrieval.evaluate_gate()
    assert len(gate) == 10 * len(RAG_FAMILIES)
    assert [result for result in gate if result.retrieved] == []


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
    assert report["metrics"]["all"]["hit_at_5"] >= report["metrics"]["all"]["hit_at_3"]
    assert report["case_metrics"]["all"]["queries"] == len(report["case_rankings"])
    assert {row["retrieved"] for row in report["gate"]} == {False}
    assert all(r["family"] in RAG_FAMILIES for r in report["rankings"])
    with pytest.raises(SystemExit):
        retrieval.main(["--json", str(destination)])


# --- Notes returned next to findings -------------------------------------------------


def test_family_route_returns_the_notes_for_what_the_rules_reported():
    from fastapi.testclient import TestClient

    from app.main import create_app

    case = json.loads(
        (
            Path(__file__).parent / "fixtures/cases/sql_injection/SQLI-V001.json"
        ).read_text()
    )
    static = {
        "request": {"method": "GET", "url": "https://shop.test/resources/site.css"},
        "response": {"status_code": 200, "headers": {}, "body": "body{margin:0}"},
    }
    with TestClient(create_app()) as client:
        hit = client.post(
            "/api/v1/family/sql_injection/analyze", json=case["transaction"]
        ).json()
        miss = client.post("/api/v1/family/sql_injection/analyze", json=static).json()
        plain = client.post("/api/v1/analyze", json=case["transaction"]).json()

    assert hit["knowledge_retriever"] == "bm25"
    assert len(hit["knowledge"]) == 5
    first = hit["knowledge"][0]
    assert set(first) == {"logic_id", "category", "source_url", "score", "mechanism"}
    assert first["logic_id"].startswith("sql_injection/error-based#")
    assert first["source_url"].startswith("https://portswigger.net/")
    # An unrelated request is not looked up, and the frozen route is unchanged.
    assert "knowledge" not in miss and "knowledge_retriever" not in miss
    assert "knowledge" not in plain


def test_sequence_route_returns_notes_for_its_own_weakness_names():
    from fastapi.testclient import TestClient

    from app.main import create_app

    def step(method: str, status: int, body: str = "") -> dict:
        return {
            "transaction": {
                "request": {
                    "method": method,
                    "url": "https://shop.test/admin-roles?username=wiener&action=upgrade",
                    "headers": {"Cookie": "session=abc"},
                },
                "response": {"status_code": status, "headers": {}, "body": body},
            }
        }

    with TestClient(create_app()) as client:
        data = client.post(
            "/api/v1/sequence/analyze",
            json={
                "family": "vertical_access_control",
                "items": [step("POST", 401, "Unauthorized"), step("GET", 200, "ok")],
            },
        ).json()

    assert [f["weakness"] for f in data["findings"]] == [VERTICAL_CONTROL_BYPASS_PAIR]
    assert data["knowledge"][0]["logic_id"].startswith(
        "vertical_access_control/method-referer-multistep#"
    )

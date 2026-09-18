import pytest

from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.infrastructure.analyzers.rag_analyzer import RAGAnalyzer


class UnusedClient(LLMClient):
    def generate(self, prompt: str) -> str:
        pytest.fail("A transaction without reflections must not call a model")


class UnusedRetriever(Retriever):
    def retrieve(self, query: str, top_k: int = 5) -> list[str]:
        pytest.fail("RAG skeleton must not access a vector store")


@pytest.fixture
def transaction():
    return HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "http://lab.local/"},
            "response": {"status_code": 200},
        }
    )


def test_llm_analyzer_without_reflections_does_not_call_model(transaction):
    assert LLMAnalyzer(UnusedClient()).analyze(transaction) == []


def test_rag_placeholder_fails_explicitly_without_calling_dependencies(transaction):
    client = UnusedClient()
    analyzer = RAGAnalyzer(client, UnusedRetriever())
    with pytest.raises(NotImplementedError, match="not implemented yet"):
        analyzer.analyze(transaction)

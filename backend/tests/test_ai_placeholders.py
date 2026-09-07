import pytest

from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.infrastructure.analyzers.rag_analyzer import RAGAnalyzer


def test_placeholders_fail_explicitly_without_calling_dependencies():
    class UnusedClient(LLMClient):
        def generate(self, prompt: str) -> str:
            pytest.fail("Skeleton must not call a model")

    class UnusedRetriever(Retriever):
        def retrieve(self, query: str, top_k: int = 5) -> list[str]:
            pytest.fail("Skeleton must not access a vector store")

    transaction = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "http://lab.local/"},
            "response": {"status_code": 200},
        }
    )
    client = UnusedClient()
    for analyzer in (LLMAnalyzer(client), RAGAnalyzer(client, UnusedRetriever())):
        with pytest.raises(NotImplementedError, match="not implemented yet"):
            analyzer.analyze(transaction)

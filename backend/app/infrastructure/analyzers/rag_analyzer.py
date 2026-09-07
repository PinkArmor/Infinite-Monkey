from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction


class RAGAnalyzer(Analyzer):
    """Handoff placeholder; retrieval and generation will be implemented here."""

    def __init__(self, llm_client: LLMClient, retriever: Retriever):
        self.llm_client = llm_client
        self.retriever = retriever

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        raise NotImplementedError("RAG analysis is not implemented yet.")

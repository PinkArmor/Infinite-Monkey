from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction


class LLMAnalyzer(Analyzer):
    """Handoff placeholder; intentionally not enabled in create_app()."""

    def __init__(self, llm_client: LLMClient):
        self.llm_client = llm_client

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        raise NotImplementedError("LLM analysis is not implemented yet.")

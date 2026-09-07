from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction


class AnalysisError(Exception):
    """Expected analysis failure, translated at the API boundary."""


class AnalysisService:
    def __init__(self, analyzer: Analyzer):
        self.analyzer = analyzer

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return self.analyzer.analyze(transaction)

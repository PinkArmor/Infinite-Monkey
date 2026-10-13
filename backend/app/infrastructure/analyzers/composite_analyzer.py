from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction


class CompositeAnalyzer(Analyzer):
    """Run several analyzers on one transaction and concatenate their findings."""

    def __init__(self, analyzers: list[Analyzer]):
        self.analyzers = analyzers

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return [f for a in self.analyzers for f in a.analyze(transaction)]

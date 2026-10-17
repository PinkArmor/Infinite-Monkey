from abc import ABC, abstractmethod

from app.domain.models.analysis_outcome import AnalysisOutcome
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction


class Analyzer(ABC):
    @abstractmethod
    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        """Analyze a transaction; an empty list is a valid result."""
        raise NotImplementedError

    def analyze_with_scope(self, transaction: HttpTransaction) -> AnalysisOutcome:
        return AnalysisOutcome(self.analyze(transaction))

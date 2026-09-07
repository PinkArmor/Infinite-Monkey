from abc import ABC, abstractmethod

from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction


class Analyzer(ABC):
    @abstractmethod
    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        """Analyze a transaction; an empty list is a valid result."""
        raise NotImplementedError

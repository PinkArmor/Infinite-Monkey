from app.domain.errors import AnalysisError
from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.analysis_outcome import AnalysisOutcome
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.fingerprint import TechnologyFingerprintEngine
from app.observation.technology_summary import (
    MAX_RESPONSE_TECHNOLOGIES,
    summarize_http_metadata,
    summarize_technologies,
)

__all__ = ["AnalysisError", "AnalysisService"]  # re-export for existing imports


class AnalysisService:
    def __init__(self, analyzer: Analyzer):
        self.analyzer = analyzer

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return self.analyzer.analyze(transaction)

    def analyze_with_scope(self, transaction: HttpTransaction) -> AnalysisOutcome:
        outcome = self.analyzer.analyze_with_scope(transaction)
        observation = TargetObservationBuilder().build(transaction)
        fingerprint = TechnologyFingerprintEngine().fingerprint(observation)
        metadata = summarize_http_metadata(
            transaction,
            include_no_technology_message=not fingerprint.conclusions,
        )
        technologies = summarize_technologies(
            fingerprint,
            limit=max(0, MAX_RESPONSE_TECHNOLOGIES - len(metadata)),
        )
        technologies = technologies + metadata
        return AnalysisOutcome(
            outcome.findings,
            outcome.analysis_scope,
            technologies,
        )

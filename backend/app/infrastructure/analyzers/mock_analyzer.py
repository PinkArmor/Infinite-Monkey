from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction


class MockAnalyzer(Analyzer):
    """Deterministic integration fixture, not a security detector."""

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return [
            Finding(
                weakness="Vertical Slice Test Finding",
                cwe=None,
                severity=Severity.INFO,
                confidence=1.0,
                evidence=[
                    Evidence(
                        location="request.url", description=transaction.request.url
                    )
                ],
                explanation=(
                    "This is a mock finding used to verify "
                    "the Burp-to-backend integration."
                ),
                recommendation="No action required.",
            )
        ]

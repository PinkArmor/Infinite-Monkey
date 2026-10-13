from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.injection.features import (
    InjectionFeatures,
    Marker,
    extract_features,
)
from app.infrastructure.analyzers.injection.llm_review import LlmReviewer

SQLI_ERROR_BASED = "SQL Injection (error-based indicator)"
SQLI_SERVER_ERROR = "Possible SQL Injection (server error after SQL payload)"
SQL_ERROR_DISCLOSURE = "Database error message disclosure"

RECOMMENDATION = (
    "Use parameterized queries or prepared statements for every value that reaches "
    "SQL; never build queries by string concatenation. Apply least-privilege DB "
    "accounts and return generic error pages while logging details server-side."
)


def _evidence(markers: list[Marker], prefix: str) -> list[Evidence]:
    return [
        Evidence(location=m.location, description=f"{prefix} [{m.kind}]: {m.excerpt}")
        for m in markers
    ]


class SqlInjectionAnalyzer(Analyzer):
    """Passive SQL injection analysis of one transaction, optionally LLM-reviewed.

    Indicators come from payloads the tester already sent (e.g. via Repeater) and
    DBMS error signatures in the response. Blind/time-based SQLi cannot be
    confirmed from a single pair and is not reported.
    """

    def __init__(self, llm_client: LLMClient | None = None):
        self.reviewer = (
            LlmReviewer(llm_client, "sql_injection.md", {"CWE-89", "CWE-209"})
            if llm_client
            else None
        )

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        features = extract_features(transaction)
        findings = self.rule_findings(features)
        if self.reviewer and (features.sql_payloads or features.sql_errors):
            return self.reviewer.review(transaction, features, findings)
        return findings

    def rule_findings(self, features: InjectionFeatures) -> list[Finding]:
        payloads, errors = features.sql_payloads, features.sql_errors
        dbms = ", ".join(sorted({m.kind for m in errors}))
        if payloads and errors:
            # Payload text echoed inside the error is the strongest passive signal.
            echoed = any(
                p.excerpt.strip("'\" ")[:20] in e.excerpt
                for p in payloads
                for e in errors
                if len(p.excerpt.strip("'\" ")) >= 3
            )
            return [
                Finding(
                    weakness=SQLI_ERROR_BASED,
                    cwe="CWE-89",
                    severity=Severity.HIGH,
                    confidence=0.9 if echoed else 0.8,
                    evidence=_evidence(payloads, "SQL payload")
                    + _evidence(errors, f"{dbms} error"),
                    explanation=(
                        f"Input containing SQL syntax was followed by a {dbms} error "
                        "in the response, which indicates the value is interpreted "
                        "inside a SQL statement. Confirm with a boolean or UNION "
                        "probe before reporting."
                    ),
                    recommendation=RECOMMENDATION,
                )
            ]
        if payloads and features.status_code >= 500:
            return [
                Finding(
                    weakness=SQLI_SERVER_ERROR,
                    cwe="CWE-89",
                    severity=Severity.MEDIUM,
                    confidence=0.4,
                    evidence=_evidence(payloads, "SQL payload")
                    + [
                        Evidence(
                            location="response.status_code",
                            description=f"HTTP {features.status_code}",
                        )
                    ],
                    explanation=(
                        "The server failed after receiving SQL metacharacters, but "
                        "no DBMS error text is visible. This may be unrelated input "
                        "validation; compare with a benign value and a balanced "
                        "payload (e.g. ' and '') to verify."
                    ),
                    recommendation=RECOMMENDATION,
                )
            ]
        if errors:
            return [
                Finding(
                    weakness=SQL_ERROR_DISCLOSURE,
                    cwe="CWE-209",
                    severity=Severity.LOW,
                    confidence=0.6,
                    evidence=_evidence(errors, f"{dbms} error"),
                    explanation=(
                        f"The response exposes a {dbms} error message. No SQL "
                        "payload was found in this request, so injection is not "
                        "established; the leak still reveals query structure."
                    ),
                    recommendation=(
                        "Return a generic error page and keep database errors in "
                        "server-side logs. Review the failing query for unsafe "
                        "string concatenation."
                    ),
                )
            ]
        return []

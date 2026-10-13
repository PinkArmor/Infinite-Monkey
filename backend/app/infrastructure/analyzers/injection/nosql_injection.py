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

NOSQLI_ERROR_BASED = "NoSQL Injection (error-based indicator)"
NOSQLI_AUTH_BYPASS = "NoSQL Injection (possible authentication bypass)"
NOSQLI_OPERATOR_ACCEPTED = "NoSQL operator accepted (unverified)"
NOSQL_ERROR_DISCLOSURE = "NoSQL database error disclosure"

RECOMMENDATION = (
    "Validate the type of every input before building queries (reject objects and "
    "arrays where a string is expected), strip or reject keys starting with '$', "
    "avoid $where/server-side JavaScript, and use the driver's typed query API "
    "(e.g. mongo-sanitize, express-mongo-sanitize, Mongoose strictQuery)."
)


def _evidence(markers: list[Marker], prefix: str) -> list[Evidence]:
    return [
        Evidence(location=m.location, description=f"{prefix} [{m.kind}]: {m.excerpt}")
        for m in markers
    ]


class NoSqlInjectionAnalyzer(Analyzer):
    """Passive NoSQL (MongoDB-style) injection analysis, optionally LLM-reviewed.

    Detects query operators or server-side JS in the request and correlates them
    with database errors or authentication success in the response.
    """

    def __init__(self, llm_client: LLMClient | None = None):
        self.reviewer = (
            LlmReviewer(llm_client, "nosql_injection.md", {"CWE-943", "CWE-209"})
            if llm_client
            else None
        )

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        features = extract_features(transaction)
        findings = self.rule_findings(features)
        if self.reviewer and (features.nosql_operators or features.nosql_errors):
            return self.reviewer.review(transaction, features, findings)
        return findings

    def rule_findings(self, features: InjectionFeatures) -> list[Finding]:
        operators, errors = features.nosql_operators, features.nosql_errors
        if operators and errors:
            return [
                Finding(
                    weakness=NOSQLI_ERROR_BASED,
                    cwe="CWE-943",
                    severity=Severity.HIGH,
                    confidence=0.8,
                    evidence=_evidence(operators, "NoSQL operator")
                    + _evidence(errors, "NoSQL error"),
                    explanation=(
                        "A query operator or JavaScript expression in the request "
                        "produced a NoSQL database error, so the input reaches the "
                        "query structure instead of being treated as a value."
                    ),
                    recommendation=RECOMMENDATION,
                )
            ]
        if operators and features.auth_endpoint and features.auth_success:
            return [
                Finding(
                    weakness=NOSQLI_AUTH_BYPASS,
                    cwe="CWE-943",
                    severity=Severity.HIGH,
                    confidence=0.6,
                    evidence=_evidence(operators, "NoSQL operator")
                    + [
                        Evidence(location="response", description=signal)
                        for signal in features.auth_success
                    ],
                    explanation=(
                        "An authentication request containing a query operator "
                        "returned signs of a successful login. If the operator "
                        "replaced a credential, the check can be bypassed. Verify "
                        "that the same request with a wrong literal password fails."
                    ),
                    recommendation=RECOMMENDATION,
                )
            ]
        if operators and 200 <= features.status_code < 300:
            return [
                Finding(
                    weakness=NOSQLI_OPERATOR_ACCEPTED,
                    cwe="CWE-943",
                    severity=Severity.LOW,
                    confidence=0.3,
                    evidence=_evidence(operators, "NoSQL operator"),
                    explanation=(
                        "The endpoint accepted a query operator without rejecting "
                        "it. This alone does not prove injection; compare responses "
                        "for $ne/$regex variants against a literal value."
                    ),
                    recommendation=RECOMMENDATION,
                )
            ]
        if errors:
            return [
                Finding(
                    weakness=NOSQL_ERROR_DISCLOSURE,
                    cwe="CWE-209",
                    severity=Severity.LOW,
                    confidence=0.6,
                    evidence=_evidence(errors, "NoSQL error"),
                    explanation=(
                        "The response exposes a NoSQL database error. No operator "
                        "injection was found in this request, so injection is not "
                        "established."
                    ),
                    recommendation=(
                        "Return generic errors and log database exceptions server-side."
                    ),
                )
            ]
        return []

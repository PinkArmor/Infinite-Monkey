import re

from app.domain.models.finding import Evidence, Finding, Severity
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.family_analyzer import (
    FamilyAnalyzer,
    marker_evidence,
)
from app.infrastructure.analyzers.common.http import Marker
from app.infrastructure.analyzers.injection.features import (
    InjectionFeatures,
    extract_features,
)

NOSQLI_ERROR_BASED = "NoSQL Injection (error-based indicator)"
NOSQLI_SERVER_ERROR = "Possible NoSQL Injection (server error after operator payload)"
NOSQLI_AUTH_BYPASS = "NoSQL Injection (possible authentication bypass)"
NOSQLI_OPERATOR_ACCEPTED = "NoSQL operator accepted (unverified)"
NOSQL_ERROR_DISCLOSURE = "NoSQL database error disclosure"
NOSQLI_JS_ACCEPTED = "NoSQL JavaScript injection payload accepted (unverified)"

OPERATOR_KINDS = {"bracket-operator", "json-operator", "embedded-operator"}
# Query-builder APIs (Strapi, qs, LoopBack) expose operators on purpose:
# filters[price][$gt]=10 is the documented syntax, not an injection.
FILTER_ROOT = re.compile(
    r"(?:^|[.\[])(?:filters?|where|query|sort|populate|_where|criteria)(?:$|[.\[\]])",
    re.IGNORECASE,
)
SYNTAX_BREAKER = re.compile(r"['\"\x00{}]")

RECOMMENDATION = (
    "Validate the type of every input before building queries (reject objects and "
    "arrays where a string is expected), strip or reject keys starting with '$', "
    "avoid $where/server-side JavaScript, and use the driver's typed query API "
    "(e.g. mongo-sanitize, express-mongo-sanitize, Mongoose strictQuery)."
)


class NoSqlInjectionAnalyzer(FamilyAnalyzer[InjectionFeatures]):
    """Passive NoSQL (MongoDB-style) injection analysis, optionally LLM-reviewed.

    Detects query operators or server-side JS in the request and correlates them
    with database errors or authentication success in the response.
    """

    prompt_name = "nosql_injection.md"
    allowed_cwes = {"CWE-943", "CWE-209"}
    weaknesses = {
        NOSQLI_ERROR_BASED,
        NOSQLI_SERVER_ERROR,
        NOSQLI_AUTH_BYPASS,
        NOSQLI_OPERATOR_ACCEPTED,
        NOSQL_ERROR_DISCLOSURE,
        NOSQLI_JS_ACCEPTED,
    }
    rag_topic = "NoSQL injection MongoDB operator"

    def extract(self, context: TransactionContext) -> InjectionFeatures:
        return extract_features(context)

    def is_relevant(self, features: InjectionFeatures) -> bool:
        return bool(features.nosql_operators or features.nosql_errors)

    def rag_query(self, features: InjectionFeatures, findings: list[Finding]) -> str:
        observed = sorted({m.kind for m in features.nosql_operators})
        if features.auth_endpoint:
            observed.append("login")
        return " ".join([super().rag_query(features, findings), *observed])

    def rule_findings(self, features: InjectionFeatures) -> list[Finding]:
        operators = [
            m
            for m in features.nosql_operators
            if m.kind in OPERATOR_KINDS and not FILTER_ROOT.search(m.location)
        ]
        scripts = [m for m in features.nosql_operators if m.kind not in OPERATOR_KINDS]
        errors = features.nosql_errors
        breakers = [
            Marker(i.location, "syntax-breaker", i.value[:60])
            for i in features.inputs
            if SYNTAX_BREAKER.search(i.value)
        ]
        injected = operators + scripts or breakers
        if injected and errors:
            return [
                Finding(
                    weakness=NOSQLI_ERROR_BASED,
                    cwe="CWE-943",
                    severity=Severity.HIGH,
                    confidence=0.8 if operators or scripts else 0.7,
                    evidence=marker_evidence(injected, "Injected input")
                    + marker_evidence(errors, "NoSQL error"),
                    explanation=(
                        "Input carrying a query operator, JavaScript or a "
                        "syntax-breaking character produced a NoSQL database "
                        "error, so it reaches the query structure instead of "
                        "being treated as a value."
                    ),
                    recommendation=RECOMMENDATION,
                )
            ]
        if injected and features.status_code >= 500:
            # Same shape as the SQL family's 5xx rule: the payload reached the
            # query layer, but the response carries no driver signature to name.
            return [
                Finding(
                    weakness=NOSQLI_SERVER_ERROR,
                    cwe="CWE-943",
                    severity=Severity.MEDIUM,
                    confidence=0.4,
                    evidence=marker_evidence(injected, "Injected input")
                    + [
                        Evidence(
                            location="response.status_code",
                            description=f"status {features.status_code}",
                        )
                    ],
                    explanation=(
                        "A query operator or JavaScript payload was followed by a "
                        "server error without a recognisable database signature. "
                        "Compare with the same request carrying a literal value to "
                        "see whether the payload causes the failure."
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
                    evidence=marker_evidence(operators, "NoSQL operator")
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
        accepted = 200 <= features.status_code < 300
        # An operator and a JavaScript payload in the same request are two
        # separate observations; reporting only the first hid the other one.
        findings: list[Finding] = []
        if operators and accepted:
            findings.append(
                Finding(
                    weakness=NOSQLI_OPERATOR_ACCEPTED,
                    cwe="CWE-943",
                    severity=Severity.LOW,
                    confidence=0.3,
                    evidence=marker_evidence(operators, "NoSQL operator"),
                    explanation=(
                        "The endpoint accepted a query operator without rejecting "
                        "it. This alone does not prove injection; compare responses "
                        "for $ne/$regex variants against a literal value."
                    ),
                    recommendation=RECOMMENDATION,
                )
            )
        if scripts and accepted:
            findings.append(
                Finding(
                    weakness=NOSQLI_JS_ACCEPTED,
                    cwe="CWE-943",
                    severity=Severity.LOW,
                    confidence=0.3,
                    evidence=marker_evidence(scripts, "JavaScript payload"),
                    explanation=(
                        "A value shaped to break out of a server-side JavaScript "
                        "query ($where / mapReduce) was accepted. Compare the "
                        "response with an always-false variant (e.g. '&&0&&') to "
                        "see whether the condition is evaluated."
                    ),
                    recommendation=RECOMMENDATION,
                )
            )
        if findings:
            return findings
        if errors:
            return [
                Finding(
                    weakness=NOSQL_ERROR_DISCLOSURE,
                    cwe="CWE-209",
                    severity=Severity.LOW,
                    confidence=0.6,
                    evidence=marker_evidence(errors, "NoSQL error"),
                    explanation=(
                        "The response exposes a NoSQL database error. No injected "
                        "input was found in this request, so injection is not "
                        "established."
                    ),
                    recommendation=(
                        "Return generic errors and log database exceptions server-side."
                    ),
                )
            ]
        return []

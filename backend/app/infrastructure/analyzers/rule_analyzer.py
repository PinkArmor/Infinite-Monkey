import re

from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction


class RuleAnalyzer(Analyzer):
    """Passive baseline: observations and hardening checks, not exploit verification."""

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        headers = {k.lower(): v for k, v in transaction.response.headers.items()}
        body = transaction.response.body or ""
        html = headers.get("content-type", "").split(";", 1)[0].strip().lower() in {
            "text/html",
            "application/xhtml+xml",
        }
        findings: list[Finding] = []

        def add(
            title: str,
            location: str,
            description: str,
            explanation: str,
            recommendation: str,
            severity: Severity = Severity.INFO,
        ) -> None:
            findings.append(
                Finding(
                    weakness=title,
                    cwe=None,
                    severity=severity,
                    confidence=1.0,
                    evidence=[Evidence(location=location, description=description)],
                    explanation=explanation,
                    recommendation=recommendation,
                )
            )

        if html and not headers.get("content-security-policy", "").strip():
            add(
                "Missing Content-Security-Policy",
                "response.headers",
                "HTML response lacks an enforcing CSP header.",
                "Hardening observation; this does not establish an XSS vulnerability.",
                "Consider a CSP appropriate to the application's resources.",
                Severity.LOW,
            )
        if (
            html
            and headers.get("x-content-type-options", "").strip().lower() != "nosniff"
        ):
            add(
                "Missing or invalid X-Content-Type-Options",
                "response.headers",
                "HTML response does not specify X-Content-Type-Options: nosniff.",
                "Hardening observation about MIME sniffing protection.",
                "Set correct Content-Type and X-Content-Type-Options: nosniff.",
                Severity.LOW,
            )
        server = headers.get("server", "")
        match = re.search(r"[A-Za-z][A-Za-z0-9_-]*/\d+(?:\.\d+)+", server)
        if match:
            add(
                "Server version disclosure",
                "response.headers.Server",
                match.group(0),
                "A version is advertised; this does not prove vulnerable software.",
                "Consider reducing version details in public response headers.",
            )
        if html:
            for name, value in transaction.request.parameters.items():
                if value and len(value) >= 3 and value in body:
                    offset = body.index(value)
                    excerpt = body[max(0, offset - 40) : offset + 160]
                    add(
                        "Reflected input (unverified)",
                        "response.body",
                        f"Parameter {name!r}, character {offset}: {excerpt}",
                        "Literal reflection only; not confirmed XSS. "
                        "Encoding, context and script execution are not verified.",
                        "Review context and apply appropriate output encoding.",
                    )
        marker = re.search(
            r"Traceback \(most recent call last\):|Exception in thread|"
            r"SQLSTATE\[[A-Z0-9]+\]",
            body,
        )
        if marker:
            add(
                "Verbose server error indicator",
                "response.body",
                marker.group(0),
                "An error-like marker appears; quoted examples may contain it too.",
                "Verify the error; keep diagnostic details in server-side logs.",
            )
        return findings

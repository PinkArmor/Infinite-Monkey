import re

from app.correlation.reflection import shown_script, sink_name
from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.services.http_normalizer import HttpNormalizer


def _reflection_line(parameter, match, body: str) -> str:
    context = match.context.value
    line = (
        f"Input {parameter.location}:{parameter.name!r} "
        f"occurrence={parameter.occurrence}, path={parameter.path}; "
        f"context={context}, character={match.offset}, "
        f"length={match.length}: {match.excerpt}"
    )
    if context != "JAVASCRIPT":
        return line
    block = shown_script(body, match.offset, match.offset + match.length)
    if not block or block in match.excerpt:
        return line
    label = sink_name(block)
    sink = f"\nSink: {label}" if label else ""
    return f"{line}{sink}\n{block}"


class RuleAnalyzer(Analyzer):
    """Passive baseline: observations and hardening checks, not exploit verification."""

    def __init__(
        self,
        normalizer: HttpNormalizer | None = None,
        feature_extractor: InjectionFeatureExtractor | None = None,
    ):
        self.normalizer = normalizer or HttpNormalizer()
        self.feature_extractor = feature_extractor or InjectionFeatureExtractor()

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        normalized = self.normalizer.normalize(transaction)
        features = self.feature_extractor.extract(normalized)
        headers = {h.name.lower(): h.value for h in normalized.response_headers}
        body = normalized.response_body
        html = normalized.content_type in {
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
            for feature in features.inputs:
                if feature.reflected:
                    parameter = feature.input
                    descriptions = [
                        _reflection_line(parameter, match, body)
                        for match in feature.reflection_locations
                    ]
                    add(
                        "Reflected input (unverified)",
                        "response.body",
                        "\n".join(descriptions),
                        "Literal reflection only; not confirmed XSS. "
                        "Context is a lexical hint; encoding safety and script "
                        "execution "
                        "are not verified. Offsets are Unicode characters, not bytes."
                        + (" Reflection list truncated." if feature.truncated else ""),
                        "Review context and apply appropriate output encoding.",
                    )
        coverage_warnings = [w for w in features.warnings if not w.startswith("Legacy")]
        if coverage_warnings:
            add(
                "Injection analysis coverage limited",
                "transaction",
                "\n".join(coverage_warnings),
                "Some inputs or reflections could not be inspected. "
                "No findings must not be interpreted as proof of safety.",
                "Review the original transaction and unsupported formats manually.",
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

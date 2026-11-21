from dataclasses import dataclass

from app.correlation.reflection import shown_script, sink_name
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult


@dataclass(frozen=True)
class _FindingTemplate:
    weakness: str
    cwe: str | None
    severity: Severity
    explanation: str
    recommendation: str


_TEMPLATES = {
    "reflected_xss_candidate": _FindingTemplate(
        weakness="Potential Reflected XSS",
        cwe="CWE-79",
        severity=Severity.MEDIUM,
        explanation=(
            "The selected input was reflected in a response context classified as a "
            "potential reflected-XSS candidate. This does not confirm browser "
            "execution."
        ),
        recommendation=(
            "Verify the reflection in an authorized browser test and apply "
            "context-appropriate output encoding."
        ),
    ),
    "harmless_reflection": _FindingTemplate(
        weakness="Reflected Input Assessed as Harmless (Unverified)",
        cwe=None,
        severity=Severity.INFO,
        explanation=(
            "The selected input was reflected and classified as harmless within the "
            "supplied evidence. This does not establish safety beyond the captured "
            "transaction."
        ),
        recommendation=(
            "Keep context-appropriate output encoding and review the original response "
            "if its rendering context changes."
        ),
    ),
    "insufficient_evidence": _FindingTemplate(
        weakness="Reflected XSS Analysis Inconclusive",
        cwe=None,
        severity=Severity.INFO,
        explanation=(
            "The supplied transaction does not contain enough grounded evidence to "
            "determine whether the selected input creates reflected XSS."
        ),
        recommendation=(
            "Review the original transaction and gather complete response context "
            "before drawing a security conclusion."
        ),
    ),
    "no_xss": _FindingTemplate(
        weakness="No Reflected XSS Evidence Observed",
        cwe=None,
        severity=Severity.INFO,
        explanation=(
            "No reflected-XSS evidence was identified for the selected input in the "
            "supplied transaction. This conclusion is limited to the captured response."
        ),
        recommendation=(
            "Continue using context-appropriate output encoding and reassess when "
            "input handling or response rendering changes."
        ),
    ),
}


class XssFindingMapper:
    """Map grounded internal XSS analysis to the stable public Finding contract."""

    def map(
        self,
        result: XssAnalysisResult,
        analysis_input: XssAnalysisInput,
        body: str = "",
    ) -> Finding:
        if not isinstance(result, XssAnalysisResult):
            raise TypeError("result must be an XssAnalysisResult")
        if not isinstance(analysis_input, XssAnalysisInput):
            raise TypeError("analysis_input must be an XssAnalysisInput")

        template = _TEMPLATES[result.classification]
        return Finding(
            weakness=template.weakness,
            cwe=template.cwe,
            severity=template.severity,
            confidence=result.confidence,
            evidence=self._map_evidence(analysis_input, body),
            explanation=template.explanation,
            recommendation=template.recommendation,
        )

    def _map_evidence(self, source: XssAnalysisInput, body: str = "") -> list[Evidence]:
        parameter = source.parameter
        parameter_description = (
            f"Input {parameter.location.value}:{parameter.name!r} "
            f"occurrence={parameter.occurrence}, path={parameter.path}"
        )
        if not source.reflection.locations:
            return [
                Evidence(
                    location=f"request.{parameter.location.value}",
                    description=(
                        f"{parameter_description}; no literal response reflection was "
                        "supplied."
                    ),
                )
            ]

        evidence: list[Evidence] = []
        for location in source.reflection.locations:
            shown = location.excerpt
            extra = ""
            if location.context == "JAVASCRIPT" and body:
                block = shown_script(
                    body, location.offset, location.offset + location.length
                )
                if block and block not in shown:
                    label = sink_name(block)
                    sink = f"\nSink: {label}" if label else ""
                    extra = f"{sink}\n{block}"
            evidence.append(
                Evidence(
                    location="response.body",
                    description=(
                        f"{parameter_description}; context={location.context}, "
                        f"character={location.offset}, length={location.length}: "
                        f"{shown}{extra}"
                    ),
                )
            )
        return evidence

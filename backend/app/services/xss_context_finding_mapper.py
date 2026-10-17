"""Render a Finding from grounded assessment fields, never model prose."""

from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.xss_context_input import (
    XssContextOccurrence,
    XssLlmAnalysisInput,
)
from app.domain.models.xss_context_result import XssContextAssessment

_WEAKNESS = {
    "reflected_xss_candidate": "Potential Reflected XSS",
    "harmless_reflection": "Reflection in Non-Executable Captured Context",
    "insufficient_evidence": "Reflected XSS Analysis Inconclusive",
}


def _context(item: XssContextOccurrence) -> str:
    return (
        f"{item.context} (subcontext {item.subcontext})"
        if item.subcontext
        else item.context
    )


def _explanation(
    result: XssContextAssessment,
    packet: XssLlmAnalysisInput,
    cited: list[XssContextOccurrence],
) -> str:
    identity = (
        f"The selected {packet.input.location} input {packet.input.name!r} "
        f"(occurrence {packet.input.occurrence}"
        + (f", path {packet.input.path!r}" if packet.input.path is not None else "")
        + ") was observed in the response."
    )
    observations = " ".join(
        f"Evidence {item.id}: {item.match_type} match in {_context(item)} "
        f"at response characters {item.response_offset_start}-"
        f"{item.response_offset_end}."
        for item in cited
    )
    contexts_unknown = bool(cited) and all(item.context == "UNKNOWN" for item in cited)
    if contexts_unknown:
        conclusion = (
            "The response contains a matching representation of the selected "
            "input, but the available capture does not establish its output "
            "context."
        )
    elif packet.encoded_only:
        conclusion = (
            "Only encoded or transformed representations were observed in "
            "the cited response locations. This capture does not establish an "
            "executable XSS path or prove that every relevant character and "
            "context is handled safely."
        )
    elif result.assessment == "reflected_xss_candidate":
        conclusion = (
            "These matching output contexts warrant further authorized "
            "XSS testing; this capture does not establish browser execution."
        )
    elif result.assessment == "harmless_reflection":
        conclusion = (
            "The cited reflections are in non-executable data contexts in "
            "this capture. This does not establish endpoint safety."
        )
    else:
        conclusion = (
            "This capture does not provide enough evidence to determine XSS "
            "exploitability or browser execution."
        )
    limitations = (
        " Limitations: " + ", ".join(packet.limitations) + "."
        if packet.limitations
        else ""
    )
    return " ".join((identity, observations, conclusion)).strip() + limitations


def _recommendation(
    packet: XssLlmAnalysisInput, cited: list[XssContextOccurrence]
) -> str:
    if packet.weak_only:
        return (
            "Repeat the authorized request with a longer distinctive benign "
            "marker and compare the same response location."
        )
    if packet.encoded_only:
        return (
            "Compare how the selected input is represented in another "
            "authorized output context or configuration. The current capture "
            "establishes only the shown encoded or transformed representation."
        )
    if cited and all(item.context == "UNKNOWN" for item in cited):
        return (
            "Collect a clearer authorized response and output context before "
            "planning an XSS-specific active test."
        )
    if packet.correlation_resolution == "AMBIGUOUS_SHARED_VALUE":
        return (
            "Use distinct benign markers for the inputs sharing this value in "
            "an authorized repeat request, then compare their response locations."
        )
    contexts = {item.context for item in cited}
    if "JAVASCRIPT" in contexts:
        return (
            "Test how JavaScript string and syntax delimiters are represented "
            "at the cited JavaScript location before drawing an exploit conclusion."
        )
    if "HTML_ATTRIBUTE" in contexts:
        return (
            "Test how attribute-delimiter characters are represented at the "
            "cited HTML attribute location before drawing an exploit conclusion."
        )
    if "HTML_TEXT" in contexts:
        return (
            "Test the selected input with a controlled benign character-set "
            "probe to determine how HTML-delimiter characters are represented "
            "at this output location."
        )
    return (
        "Review the cited response data context in an authorized capture "
        "before planning an XSS-specific active test."
    )


class XssContextFindingMapper:
    def map(self, result: XssContextAssessment, packet: XssLlmAnalysisInput) -> Finding:
        selected = {item.id: item for item in packet.occurrences}
        # The parser validates model-cited IDs. An insufficient assessment may
        # cite none, so display one packet-derived representative in that case.
        evidence_ids = result.evidence_ids or [packet.occurrences[0].id]
        cited = [selected[id_] for id_ in evidence_ids]
        evidence = [
            Evidence(
                location="response.body",
                description=(
                    f"{item.id}; input {packet.input.location}:{packet.input.name!r} "
                    f"occurrence={packet.input.occurrence}, path={packet.input.path}; "
                    f"context={item.context}, match={item.match_type}, "
                    f"character={item.response_offset_start}-"
                    f"{item.response_offset_end}: "
                    f"{item.excerpt}"
                ),
            )
            for item in cited
        ]
        confidence = {
            "reflected_xss_candidate": 0.70,
            "harmless_reflection": 0.65,
            "insufficient_evidence": 0.25,
        }[result.assessment]
        if packet.body_scan_status != "COMPLETE" or (
            packet.sampling.correlation_sampled or packet.sampling.llm_sampled
        ):
            confidence = min(confidence, 0.55)
        explanation = _explanation(result, packet, cited)
        recommendation = _recommendation(packet, cited)
        return Finding(
            weakness=_WEAKNESS[result.assessment],
            cwe="CWE-79" if result.assessment == "reflected_xss_candidate" else None,
            severity=(
                Severity.MEDIUM
                if result.assessment == "reflected_xss_candidate"
                else Severity.INFO
            ),
            confidence=confidence,
            evidence=evidence,
            explanation=explanation,
            recommendation=recommendation,
        )

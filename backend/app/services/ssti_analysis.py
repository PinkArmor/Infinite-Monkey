"""Passive SSTI analysis for the captured transaction.

This mirrors the XSS analysis step: choosing SSTI returns findings immediately.
It does not send a probe and does not call the model.
"""

from __future__ import annotations

from app.api.analyze import AnalyzeResponse
from app.domain.models.analysis_outcome import AnalysisScope
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation
from app.services.http_normalizer import HttpNormalizer
from app.services.ssti_signals import SSTI_PARAMETER_NAMES, technology_hint

_SSTI_REFERENCES = "\n".join(
    (
        "OWASP: A03:2021 Injection",
        "WSTG: WSTG-INPV-18 Server-side Template Injection",
        "CVSS 3.1: 6.5 Medium if evaluation is confirmed",
        "Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "That score covers template evaluation, not command execution.",
    )
)


def build_ssti_analysis(transaction: HttpTransaction) -> AnalyzeResponse:
    normalized = HttpNormalizer().normalize(transaction)
    inputs = [
        item
        for item in normalized.inputs
        if item.location in {InputLocation.QUERY, InputLocation.FORM}
    ]
    ranked = sorted(
        inputs,
        key=lambda item: (
            0 if item.name.lower() in SSTI_PARAMETER_NAMES else 1,
            item.name,
        ),
    )
    body = transaction.response.body or ""
    hint = technology_hint(transaction.response)
    evidence: list[Evidence] = []
    if hint:
        evidence.append(
            Evidence(location="response", description=f"Technology hint: {hint}.")
        )
    reflected = 0
    for item in ranked:
        seen = bool(item.value) and item.value in body
        if seen:
            reflected += 1
        where = item.location.value
        named = item.name.lower() in SSTI_PARAMETER_NAMES
        evidence.append(
            Evidence(
                location=f"{where}:{item.name}",
                description=(
                    f"{'Named SSTI input' if named else 'Other input'} "
                    f"{item.name} is "
                    + ("reflected in the response." if seen else "not reflected.")
                ),
            )
        )
    if not ranked:
        finding = Finding(
            weakness="Server-Side Template Injection",
            cwe="CWE-1336",
            severity=Severity.INFO,
            confidence=0.2,
            evidence=evidence,
            explanation=(
                "No query or form input is available.\n"
                "SSTI analysis did not call the model.\n\n" + _SSTI_REFERENCES
            ),
            recommendation=(
                "Capture a request that sends a template or content parameter."
            ),
        )
        eligible = 0
    else:
        named_count = sum(
            1 for item in ranked if item.name.lower() in SSTI_PARAMETER_NAMES
        )
        finding = Finding(
            weakness="Server-Side Template Injection",
            cwe="CWE-1336",
            severity=Severity.LOW if hint or reflected else Severity.INFO,
            confidence=0.6 if hint else 0.4,
            evidence=evidence,
            explanation="\n".join(
                (
                    f"Reviewed {len(ranked)} input(s); "
                    f"{named_count} match the SSTI name list.",
                    f"{reflected} value(s) are reflected.",
                    f"Engine hint: {hint}." if hint else "No template engine hint.",
                    "This is review evidence, not confirmed template evaluation.",
                    "",
                    _SSTI_REFERENCES,
                )
            ),
            recommendation=(
                "Create an active SSTI plan and send the arithmetic probe "
                "for the selected input."
            ),
        )
        eligible = len(ranked)
    return AnalyzeResponse(
        findings=[finding],
        analysis_scope=AnalysisScope(
            eligible_candidates=eligible,
            analyzed_candidates=eligible,
            omitted_candidates=0,
            truncated=False,
        ),
    )

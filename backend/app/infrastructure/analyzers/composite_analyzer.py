import logging
from collections.abc import Callable, Sequence
from functools import partial

from app.domain.errors import AnalysisError
from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction

logger = logging.getLogger("uvicorn.error")


def incomplete_finding(name: str, error: Exception) -> Finding:
    """Visible marker for a part of the analysis that failed."""
    return Finding(
        weakness=f"Analysis incomplete ({name})",
        cwe=None,
        severity=Severity.INFO,
        confidence=1.0,
        evidence=[Evidence(location="analyzer", description=type(error).__name__)],
        explanation=(
            f"The {name} analyzer failed, so its findings are missing from this "
            "result. The other analyzers completed normally."
        ),
        recommendation="Resend the request; check backend logs if it repeats.",
    )


REVIEW_REJECTED = "LLM review rejected"
DIAGNOSTIC_PREFIXES = ("Analysis incomplete", REVIEW_REJECTED)


def review_rejected_finding(name: str, error: Exception) -> Finding:
    """Visible marker that the model answer failed validation for one family."""
    return Finding(
        weakness=f"{REVIEW_REJECTED} ({name})",
        cwe=None,
        severity=Severity.INFO,
        confidence=1.0,
        evidence=[Evidence(location="analyzer", description=str(error))],
        explanation=(
            f"The model answer for {name} failed schema or grounding checks and was "
            "discarded. The passive rule findings for this family are shown "
            "without LLM review."
        ),
        recommendation="Review the rule findings manually or resend the request.",
    )


def is_diagnostic(finding: Finding) -> bool:
    """Findings that describe the analysis itself, not the target."""
    return finding.cwe is None and finding.weakness.startswith(DIAGNOSTIC_PREFIXES)


def run_isolated(
    parts: Sequence[tuple[str, Callable[[], list[Finding]]]],
) -> list[Finding]:
    """Run each part; a failure becomes an ``incomplete_finding``.

    Raises ``AnalysisError`` only when every part failed, so an all-failed run is
    never reported as a clean result.
    """
    findings: list[Finding] = []
    failures: list[Exception] = []
    for name, run in parts:
        try:
            findings.extend(run())
        except Exception as exc:
            # Log the type only: messages may contain request data.
            logger.error(
                "analyzer_failed name=%s error_type=%s", name, type(exc).__name__
            )
            failures.append(exc)
            findings.append(incomplete_finding(name, exc))
    if parts and len(failures) == len(parts):
        raise AnalysisError("All analyzers failed.") from failures[0]
    return findings


def _covers(specific: Finding, generic: Finding) -> bool:
    """``specific`` reports the same observation as ``generic`` with more detail."""
    return all(
        any(
            g.location == s.location and g.description in s.description
            for s in specific.evidence
        )
        for g in generic.evidence
    )


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Drop exact repeats, and CWE-less findings covered by a CWE-specific one."""
    unique: list[Finding] = []
    for finding in findings:
        if finding not in unique:
            unique.append(finding)
    return [
        f
        for f in unique
        if f.cwe is not None
        or not f.evidence
        or not any(o.cwe is not None and _covers(o, f) for o in unique)
    ]


class CompositeAnalyzer(Analyzer):
    """Run several analyzers on one transaction, isolate failures, merge findings."""

    def __init__(self, analyzers: list[Analyzer]):
        self.analyzers = analyzers

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return deduplicate(
            run_isolated(
                [
                    (type(a).__name__, partial(a.analyze, transaction))
                    for a in self.analyzers
                ]
            )
        )

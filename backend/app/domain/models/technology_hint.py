"""Bounded, non-raw fingerprint data shared by the response and XSS prompt."""

from dataclasses import dataclass


@dataclass(frozen=True)
class TechnologyHint:
    technology: str
    category: str
    confidence: str
    version: str | None
    version_state: str
    source: str
    evidence_rule_ids: tuple[str, ...]
    version_evidence_rule_ids: tuple[str, ...]

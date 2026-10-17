from dataclasses import dataclass


@dataclass(frozen=True)
class InputReference:
    name: str
    location: str
    occurrence: int
    path: str | None


@dataclass(frozen=True)
class InputSemantic:
    input: InputReference
    tags: tuple[str, ...]
    matched_rule_ids: tuple[str, ...]


@dataclass(frozen=True)
class InputSemanticResult:
    semantics: tuple[InputSemantic, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class VulnerabilityCandidate:
    input: InputReference
    vulnerability: str
    priority: str
    matched_rule_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    supporting_signals: tuple[str, ...] = ()


@dataclass(frozen=True)
class VulnerabilityCandidateResult:
    semantics: tuple[InputSemantic, ...]
    candidates: tuple[VulnerabilityCandidate, ...]
    warnings: tuple[str, ...] = ()

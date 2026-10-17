from dataclasses import dataclass

from app.classification.models import VulnerabilityCandidateResult
from app.correlation.models import InputResponseCorrelationResult


@dataclass(frozen=True)
class ObservedInput:
    name: str
    location: str
    occurrence: int
    path: str | None
    value: str | None
    sensitivity: str
    value_state: str
    secret_type: str | None
    tags: tuple[str, ...]


@dataclass(frozen=True)
class ObservedHeader:
    name: str
    value: str | None
    sensitivity: str
    value_state: str


@dataclass(frozen=True)
class ObservedCookie:
    name: str
    present: bool
    value_state: str = "REDACTED"


@dataclass(frozen=True)
class BodySegment:
    start: int
    end: int
    text: str


@dataclass(frozen=True)
class BodyScan:
    original_length_chars: int
    scanned_length_chars: int
    truncated: bool
    status: str
    segments: tuple[BodySegment, ...]


@dataclass(frozen=True)
class RequestObservation:
    method: str
    scheme: str
    host: str
    port: int | None
    path: str
    url: str
    headers: tuple[ObservedHeader, ...]
    cookies: tuple[ObservedCookie, ...]
    inputs: tuple[ObservedInput, ...]
    input_coverage: str
    body_media_type: str
    body_media_type_state: str
    body_length_chars: int | None


@dataclass(frozen=True)
class ResponseObservation:
    status_code: int | None
    headers: tuple[ObservedHeader, ...]
    cookies: tuple[ObservedCookie, ...]
    content_type: str
    content_type_state: str
    body_scan: BodyScan
    response_time_ms: int | None = None
    timing_state: str = "UNAVAILABLE"
    body_size_bytes: int | None = None
    body_size_bytes_state: str = "UNAVAILABLE"


@dataclass(frozen=True)
class TargetObservation:
    request: RequestObservation
    response: ResponseObservation
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class TechnologyEvidence:
    rule_id: str
    source: str
    locator: str
    matched_excerpt: str
    technology: str
    category: str
    strength: str
    evidence_group: str
    locators: tuple[str, ...] = ()
    observed_version: str | None = None


@dataclass(frozen=True)
class TechnologyProvenance:
    type: str
    confidence: str
    rule_id: str | None = None
    source_technology: str | None = None


@dataclass(frozen=True)
class TechnologyConclusion:
    technology: str
    category: str
    confidence: str
    provenance: tuple[TechnologyProvenance, ...]
    evidence_rule_ids: tuple[str, ...]
    version: str | None = None
    version_state: str = "UNKNOWN"
    version_evidence_rule_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class TechnologyFingerprintResult:
    evidence: tuple[TechnologyEvidence, ...]
    conclusions: tuple[TechnologyConclusion, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class HttpEvidencePreview:
    request_excerpt: str
    response_excerpt: str
    request_excerpt_truncated: bool
    response_excerpt_truncated: bool


@dataclass(frozen=True)
class PreviewListCoverage:
    original_count: int
    emitted_count: int
    truncated: bool


@dataclass(frozen=True)
class AnalysisContextPreview:
    observation: dict[str, object]
    technology: TechnologyFingerprintResult
    correlations: InputResponseCorrelationResult
    candidates: VulnerabilityCandidateResult
    http_evidence: HttpEvidencePreview
    preview_lists: dict[str, PreviewListCoverage]
    preview_truncated_fields: tuple[str, ...]

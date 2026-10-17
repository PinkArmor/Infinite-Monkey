"""Strict, reusable SEC-EVAL-1.0 data contracts."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = "SEC-EVAL-1.0"
LOCK_VERSION = "SEC-EVAL-LOCK-1.0"
CaseId = str
Split = Literal["dev", "pilot", "main", "prompt_example"]
Digest = str


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


def timezone_aware(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    return value


class HeaderEntry(StrictModel):
    name: str
    value: str


class HttpRequest(StrictModel):
    method: str = Field(min_length=1)
    url: str = Field(min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    # None/absent falls back to the map; [] is authoritative. Preserve
    # model_fields_set when serializing with exclude_unset=True.
    header_entries: list[HeaderEntry] | None = None
    body: str | None = None
    parameters: dict[str, str] = Field(default_factory=dict)


class HttpResponse(StrictModel):
    status_code: int = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    header_entries: list[HeaderEntry] | None = None
    body: str | None = None


class HttpTransaction(StrictModel):
    request: HttpRequest
    response: HttpResponse


class SourceRef(StrictModel):
    source_id: str = Field(min_length=1)
    acquisition: Literal["synthetic", "capture", "adapted"]
    reference: str | None = None

    @model_validator(mode="after")
    def require_reference(self) -> "SourceRef":
        if self.acquisition != "synthetic" and not (
            self.reference and self.reference.strip()
        ):
            raise ValueError("Capture/adapted source requires reference")
        return self


class Sanitization(StrictModel):
    status: Literal["pending", "sanitized", "not_applicable"]
    sanitization_policy_version: str | None = None
    removed_fields: list[str] = Field(default_factory=list)
    replaced_fields: list[str] = Field(default_factory=list)
    reviewed_by: str | None = None
    reviewer_type: Literal["human"] | None = None
    reviewed_at: datetime | None = None

    @model_validator(mode="after")
    def review_metadata(self) -> "Sanitization":
        if self.reviewed_at is not None:
            timezone_aware(self.reviewed_at)
        if self.status == "sanitized" and not all(
            (
                self.sanitization_policy_version,
                self.reviewed_by,
                self.reviewer_type,
                self.reviewed_at,
            )
        ):
            raise ValueError("Sanitized data needs policy and human review metadata")
        return self


class CaseMetadata(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    case_id: CaseId = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    domain: str = Field(min_length=1)
    task: str = Field(min_length=1)
    dataset_split: Split
    scenario_family_id: str = Field(min_length=1)
    source: SourceRef
    sanitization: Sanitization
    created_at: datetime

    @model_validator(mode="after")
    def case_rules(self) -> "CaseMetadata":
        timezone_aware(self.created_at)
        if self.source.acquisition == "synthetic":
            if self.sanitization.status != "not_applicable":
                raise ValueError("Local synthetic case must use not_applicable")
        elif self.sanitization.status == "not_applicable":
            raise ValueError("External source cannot use not_applicable")
        return self


class SourceEntry(StrictModel):
    source_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    reference: str | None = None


class SourceCatalog(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    sources: list[SourceEntry]

    @model_validator(mode="after")
    def unique_ids(self) -> "SourceCatalog":
        ids = [source.source_id for source in self.sources]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate source ID in catalog")
        return self


class SourceSnapshot(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    sources: list[SourceEntry]

    @model_validator(mode="after")
    def ordered_unique(self) -> "SourceSnapshot":
        ids = [source.source_id for source in self.sources]
        if ids != sorted(set(ids)):
            raise ValueError("Source snapshot IDs must be unique and sorted")
        return self


class ManifestEntry(StrictModel):
    case_id: CaseId = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    case_path: str = Field(min_length=1)
    ground_truth_path: str = Field(min_length=1)
    fixture_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")


class DatasetManifest(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    dataset_id: str = Field(min_length=1)
    dataset_revision: int = Field(ge=1)
    parent_revision: int | None = None
    revision_reason: str = Field(min_length=1)
    revision_status: Literal["draft", "locked"] = "draft"
    created_at: datetime
    domain: str = Field(min_length=1)
    task: str = Field(min_length=1)
    dataset_split: Split
    rubric_version: str = Field(min_length=1)
    rubric_path: str = Field(min_length=1)
    annotation_protocol: Literal[
        "ai_assisted_human_review", "independent_ab", "human_single"
    ]
    normalizer_id: str = Field(min_length=1)
    normalizer_digest: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    cases: list[ManifestEntry] = Field(min_length=1)

    @model_validator(mode="after")
    def manifest_rules(self) -> "DatasetManifest":
        timezone_aware(self.created_at)
        if self.parent_revision != (
            None if self.dataset_revision == 1 else self.dataset_revision - 1
        ):
            raise ValueError("Parent revision must be the preceding revision")
        ids = [item.case_id for item in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate case_id in manifest")
        return self


class LockedArtifact(StrictModel):
    path: str = Field(min_length=1)
    sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")


class DatasetLock(StrictModel):
    lock_version: Literal["SEC-EVAL-LOCK-1.0"]
    dataset_id: str
    dataset_revision: int = Field(ge=1)
    schema_version: Literal["SEC-EVAL-1.0"]
    dataset_split: Split
    rubric_version: str
    normalizer_digest: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    locked_at: datetime
    artifacts: list[LockedArtifact] = Field(min_length=1)

    @model_validator(mode="after")
    def lock_rules(self) -> "DatasetLock":
        timezone_aware(self.locked_at)
        paths = [item.path for item in self.artifacts]
        if paths != sorted(set(paths)):
            raise ValueError("Lock artifact paths must be unique and sorted")
        return self


class RunManifest(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    run_id: str = Field(min_length=1)
    dataset_id: str = Field(min_length=1)
    dataset_revision: int = Field(ge=1)
    dataset_lock_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    rubric_version: str
    baseline_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    evaluation_code_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    prompt_version: str
    prompt_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    model_name: str
    model_digest: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    ollama_version: str
    effective_settings: dict[str, int | float | bool]
    machine_summary: str
    started_at: datetime

    @model_validator(mode="after")
    def run_time(self) -> "RunManifest":
        timezone_aware(self.started_at)
        allowed = {
            "num_ctx",
            "num_predict",
            "temperature",
            "top_p",
            "top_k",
            "seed",
            "llm_timeout_seconds",
            "ai_request_timeout_seconds",
            "think",
        }
        if set(self.effective_settings) - allowed:
            raise ValueError("Run settings contain non-allowlisted fields")
        return self


class ResultEnvelope(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    case_id: CaseId
    fixture_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    run_id: str
    run_manifest_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    dataset_id: str
    dataset_revision: int = Field(ge=1)
    dataset_lock_sha256: Digest = Field(pattern=r"^[0-9a-f]{64}$")
    attempt: int = Field(ge=1)
    started_at: datetime
    completed_at: datetime | None = None
    status: Literal["reserved", "completed", "failed"]
    http_status: int | None = Field(default=None, ge=100, le=599)
    error_code: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{1,63}$")
    analysis_latency_ms: int | None = Field(default=None, ge=0)
    environment_failure: bool = False
    rerun_reason: str | None = None

    @model_validator(mode="after")
    def result_rules(self) -> "ResultEnvelope":
        timezone_aware(self.started_at)
        if self.completed_at is not None:
            timezone_aware(self.completed_at)
        if self.status == "reserved" and self.completed_at is not None:
            raise ValueError("Reserved attempt cannot have completed_at")
        if self.status != "reserved" and self.completed_at is None:
            raise ValueError("Finished attempt needs completed_at")
        if self.attempt > 1 and not (self.environment_failure and self.rerun_reason):
            raise ValueError("Rerun needs external environment failure and reason")
        return self

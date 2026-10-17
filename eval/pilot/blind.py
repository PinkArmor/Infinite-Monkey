"""Validate all pilot fixtures and blind annotations before model execution."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from app.services.http_normalizer import HttpNormalizer
from pydantic import Field, model_validator

from eval.schemas.models import (
    CaseAnnotations,
    CaseFixture,
    Classification,
    Context,
    EvaluationCase,
    EvidenceSpanLabel,
    InputAnnotation,
    ReflectionForm,
    StrictModel,
    assemble_case,
)

RUBRIC_VERSION = "EVAL-01-RUBRIC-0.1"
BASELINE_COMMIT = "c24788c66971d25054d4966328792f74bf970875"
AnnotationMethod = Literal["independent_ab", "ai_assisted_human_review"]
FORBIDDEN_KEYS = {
    "classification",
    "confidence",
    "evidence",
    "explanation",
    "recommendation",
    "actual_classification",
    "actual_context",
    "findings",
    "model_output",
    "model_response",
    "qwen_output",
    "model_latency_ms",
    "analysis_latency_ms",
}


class PilotEntry(StrictModel):
    case_id: str = Field(pattern=r"^p(0[1-9]|10)$")
    source_type: Literal["local", "academy"]
    fixture_path: str
    fixture_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class PilotManifest(StrictModel):
    rubric_version: str
    baseline_commit: str
    status: Literal["awaiting_blind_annotation", "locked"]
    annotation_method: AnnotationMethod = "independent_ab"
    expected_input_count: int = Field(default=12, gt=0)
    cases: list[PilotEntry]

    @model_validator(mode="after")
    def ten_unique_cases(self) -> "PilotManifest":
        if len(self.cases) != 10 or {c.case_id for c in self.cases} != {
            f"p{i:02d}" for i in range(1, 11)
        }:
            raise ValueError("Pilot requires exactly p01 through p10")
        if self.rubric_version != RUBRIC_VERSION:
            raise ValueError("Pilot rubric version mismatch")
        if self.baseline_commit != BASELINE_COMMIT:
            raise ValueError("Pilot production baseline mismatch")
        return self


class IndependentInput(StrictModel):
    input_index: int = Field(ge=0)
    reflection_form: ReflectionForm
    label_status: Literal["labeled", "unknown"]
    final_label: Classification | None = None
    reason: str | None = None
    expected_context: Context | None = None
    spans: list[EvidenceSpanLabel] = Field(default_factory=list)

    @model_validator(mode="after")
    def consistent_label(self) -> "IndependentInput":
        if self.reflection_form == "none" and self.label_status != "unknown":
            raise ValueError("Non-reflected input has no model-call class")
        if self.label_status == "labeled" and self.final_label is None:
            raise ValueError("Labeled input needs final_label")
        if self.label_status == "unknown" and (
            self.final_label is not None or not self.reason
        ):
            raise ValueError("Unknown input needs null label and reason")
        return self


class IndependentLabels(StrictModel):
    case_id: str
    rubric_version: str
    fixture_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    annotator_id: Literal["annotator_a", "annotator_b"]
    annotator_type: Literal["human", "ai_independent"]
    submitted_at: datetime
    annotations: list[IndependentInput]

    @model_validator(mode="after")
    def timestamp_has_timezone(self) -> "IndependentLabels":
        if self.submitted_at.utcoffset() is None:
            raise ValueError("Independent submission needs a timezone")
        return self


class AssistedReview(StrictModel):
    prepared_by: Literal["assistant"]
    annotation_origin: Literal["ai_assisted_human_review"]
    independent_annotation: Literal[False]
    official_submission: Literal[False]
    prepared_at: datetime
    reviewer_type: Literal["human"]
    ai_assistance: Literal[True]
    review_status: Literal["pending", "accepted", "rejected", "changes_requested"]
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_time_basis: str | None = None
    review_source: str | None = None


class AssistedLabels(StrictModel):
    case_id: str
    rubric_version: str
    fixture_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    draft_metadata: AssistedReview
    annotations: list[IndependentInput]


class GroundTruthLock(StrictModel):
    annotation_method: AnnotationMethod
    rubric_version: str
    baseline_commit: str
    input_count: int = Field(gt=0)
    locked_at: datetime
    artifacts: dict[str, str]


def _read_json(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object: {path.name}")
    return data


def _check_no_model_fields(value) -> None:
    if isinstance(value, dict):
        if FORBIDDEN_KEYS.intersection(value):
            raise ValueError("Model result field found in a blind input")
        for child in value.values():
            _check_no_model_fields(child)
    elif isinstance(value, list):
        for child in value:
            _check_no_model_fields(child)


def _span_bounds(annotations, body: str) -> None:
    for annotation in annotations:
        seen = set()
        for span in annotation.spans:
            key = (span.offset, span.length)
            if key in seen or span.offset + span.length > len(body):
                raise ValueError("Duplicate or out-of-bounds response span")
            seen.add(key)


def _indices(annotations, count: int) -> None:
    if {item.input_index for item in annotations} != set(range(count)) or len(
        annotations
    ) != count:
        raise ValueError("Every normalized input must be annotated exactly once")


def _valid_time(value: datetime | None, description: str) -> datetime:
    if value is None or value.utcoffset() is None:
        raise ValueError(f"{description} needs a timezone-aware timestamp")
    if value > datetime.now(timezone.utc):
        raise ValueError(f"{description} cannot be in the future")
    return value


def _fixtures(repo_root: Path) -> tuple[PilotManifest, list[CaseFixture]]:
    root = repo_root.resolve()
    pilot = root / "eval" / "pilot"
    manifest = PilotManifest.model_validate(_read_json(pilot / "manifest.json"))
    results = pilot / "results"
    if results.exists() and any(
        path.is_file() and path.name != ".gitkeep" for path in results.rglob("*")
    ):
        raise ValueError("Pilot result artifacts exist before blind lock")
    fixtures = []
    for entry in manifest.cases:
        fixture_path = (root / entry.fixture_path).resolve()
        allowed = root / (
            "plan" if entry.source_type == "academy" else "eval/pilot/cases"
        )
        if not fixture_path.is_relative_to(allowed.resolve()):
            raise ValueError("Fixture path is outside its allowed directory")
        raw = fixture_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry.fixture_sha256:
            raise ValueError(f"Fixture hash mismatch: {entry.case_id}")
        fixture_data = _read_json(fixture_path)
        _check_no_model_fields(fixture_data)
        fixture = CaseFixture.model_validate(fixture_data)
        if (fixture.case_id, fixture.source_type, fixture.stage) != (
            entry.case_id,
            entry.source_type,
            "pilot",
        ):
            raise ValueError("Fixture identity differs from pilot manifest")
        fixtures.append(fixture)
    return manifest, fixtures


def _identity(labels, manifest: PilotManifest, entry: PilotEntry) -> None:
    if (labels.case_id, labels.rubric_version, labels.fixture_sha256) != (
        entry.case_id,
        manifest.rubric_version,
        entry.fixture_sha256,
    ):
        raise ValueError("Label identity, rubric or fixture hash mismatch")


def _load_labels(path: Path, model):
    raw = path.read_text("utf-8")
    _check_no_model_fields(json.loads(raw))
    return model.model_validate_json(raw)


def _assisted_labels(root, manifest, entry, locked_at):
    path = root / "eval/pilot/labels/annotator_a" / f"{entry.case_id}.json"
    labels = _load_labels(path, AssistedLabels)
    _identity(labels, manifest, entry)
    review = labels.draft_metadata
    if review.review_status != "accepted":
        raise ValueError("Every assisted case needs accepted human review")
    if not review.reviewed_by or not review.reviewed_by.strip():
        raise ValueError("Human reviewer must be recorded")
    prepared_at = _valid_time(review.prepared_at, "Preparation")
    reviewed_at = _valid_time(review.reviewed_at, "Human review")
    if reviewed_at < prepared_at:
        raise ValueError("Human review must follow preparation")
    if locked_at is not None and reviewed_at > locked_at:
        raise ValueError("Ground truth lock must follow human review")
    items = [
        InputAnnotation(
            input_index=item.input_index,
            reflection_form=item.reflection_form,
            final_label=item.final_label,
            label_status=item.label_status,
            adjudication_reason=item.reason,
            label_locked_at=locked_at,
            expected_context=item.expected_context,
            spans=item.spans,
        )
        for item in labels.annotations
    ]
    return CaseAnnotations(
        case_id=entry.case_id,
        rubric_version=manifest.rubric_version,
        fixture_sha256=entry.fixture_sha256,
        annotations=items,
    ), [path]


def _independent_labels(root, manifest, entry, count, body, locked_at):
    pilot = root / "eval/pilot"
    independent = {}
    submission_times = []
    paths = []
    for name in ("annotator_a", "annotator_b"):
        path = pilot / "labels" / name / f"{entry.case_id}.json"
        labels = _load_labels(path, IndependentLabels)
        paths.append(path)
        _identity(labels, manifest, entry)
        if labels.annotator_id != name:
            raise ValueError("Independent annotator identity mismatch")
        if name == "annotator_a" and labels.annotator_type != "human":
            raise ValueError("Annotator A must be the human maintainer")
        _indices(labels.annotations, count)
        _span_bounds(labels.annotations, body)
        independent[name] = {item.input_index: item for item in labels.annotations}
        submission_times.append(_valid_time(labels.submitted_at, "Submission"))
    final_path = pilot / "adjudicated" / f"{entry.case_id}.json"
    final = _load_labels(final_path, CaseAnnotations)
    paths.append(final_path)
    _identity(final, manifest, entry)
    for item in final.annotations:
        a = independent["annotator_a"].get(item.input_index)
        b = independent["annotator_b"].get(item.input_index)
        if a is None or b is None:
            raise ValueError("Adjudicated input index is invalid")
        if (item.annotator_a_label, item.annotator_b_label) != (
            a.final_label,
            b.final_label,
        ):
            raise ValueError("Adjudicated A/B labels differ from blind files")
        decided_at = _valid_time(item.label_locked_at, "Adjudication")
        if any(decided_at < submitted for submitted in submission_times):
            raise ValueError("Adjudication must follow both blind submissions")
        if locked_at is not None and decided_at > locked_at:
            raise ValueError("Ground truth lock must follow adjudication")
        disagreement = (
            a.final_label != b.final_label
            or a.reflection_form != b.reflection_form
            or a.expected_context != b.expected_context
            or a.spans != b.spans
        )
        if disagreement and not (item.adjudicator and item.adjudication_reason):
            raise ValueError("Disagreement requires adjudication metadata")
    return final, paths


def _ground_truth(root, manifest, fixtures, locked_at=None):
    cases = []
    paths = [root / "eval/pilot/manifest.json", root / "eval/rubric/README.md"]
    count = 0
    for entry, fixture in zip(manifest.cases, fixtures, strict=True):
        paths.append(root / entry.fixture_path)
        inputs = HttpNormalizer().normalize(fixture.transaction).inputs
        body = fixture.transaction.response.body or ""
        if manifest.annotation_method == "ai_assisted_human_review":
            labels, label_paths = _assisted_labels(root, manifest, entry, locked_at)
        else:
            labels, label_paths = _independent_labels(
                root, manifest, entry, len(inputs), body, locked_at
            )
        _indices(labels.annotations, len(inputs))
        _span_bounds(labels.annotations, body)
        paths.extend(label_paths)
        cases.append(assemble_case(fixture, labels))
        count += len(inputs)
    if count != manifest.expected_input_count:
        raise ValueError("Normalized input count differs from pilot manifest")
    return cases, paths


def _artifact_hashes(root: Path, paths: list[Path]) -> dict[str, str]:
    hashes = {}
    for path in paths:
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError("Ground truth artifact is outside repository")
        hashes[path.relative_to(root).as_posix()] = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
    return hashes


def _locked_ground_truth(root: Path):
    manifest, fixtures = _fixtures(root)
    # Validate submissions before reporting a missing lock, for actionable errors.
    _ground_truth(root, manifest, fixtures)
    lock = GroundTruthLock.model_validate_json(
        (root / "eval/pilot/ground_truth.lock.json").read_text("utf-8")
    )
    _valid_time(lock.locked_at, "Ground truth lock")
    if manifest.status != "locked" or (
        lock.annotation_method,
        lock.rubric_version,
        lock.baseline_commit,
        lock.input_count,
    ) != (
        manifest.annotation_method,
        manifest.rubric_version,
        manifest.baseline_commit,
        manifest.expected_input_count,
    ):
        raise ValueError("Ground truth lock metadata differs from manifest")
    cases, paths = _ground_truth(root, manifest, fixtures, lock.locked_at)
    if lock.artifacts != _artifact_hashes(root, paths):
        raise ValueError("Ground truth changed after lock")
    return manifest, cases


def lock_pilot(repo_root: Path) -> GroundTruthLock:
    """Seal reviewed annotation bytes once, under the selected protocol."""
    root = repo_root.resolve()
    path = root / "eval/pilot/ground_truth.lock.json"
    if path.exists():
        raise FileExistsError("Ground truth is already locked; refusing to relock")
    manifest, fixtures = _fixtures(root)
    _ground_truth(root, manifest, fixtures)
    locked_at = datetime.now(timezone.utc)
    _, paths = _ground_truth(root, manifest, fixtures, locked_at)
    manifest.status = "locked"
    (root / "eval/pilot/manifest.json").write_text(
        manifest.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    lock = GroundTruthLock(
        annotation_method=manifest.annotation_method,
        rubric_version=manifest.rubric_version,
        baseline_commit=manifest.baseline_commit,
        input_count=manifest.expected_input_count,
        locked_at=locked_at,
        artifacts=_artifact_hashes(root, paths),
    )
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(lock.model_dump_json(indent=2) + "\n")
    return lock


def check_blind_state(
    repo_root: Path, *, require_locked: bool = False
) -> PilotManifest:
    """Check pre-model data integrity, with optional reviewed-ground-truth lock."""
    root = repo_root.resolve()
    if require_locked:
        manifest, _ = _locked_ground_truth(root)
        return manifest
    manifest, _ = _fixtures(root)
    return manifest


def load_locked_cases(repo_root: Path) -> list[EvaluationCase]:
    """Return protocol-neutral locked cases; never fabricate A/B labels."""
    _, cases = _locked_ground_truth(repo_root.resolve())
    return cases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-locked", action="store_true")
    parser.add_argument(
        "--lock", action="store_true", help="Seal reviewed ground truth once"
    )
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[2]
    if args.lock:
        lock_pilot(repo_root)
    require_locked = args.require_locked or args.lock
    manifest = check_blind_state(repo_root, require_locked=require_locked)
    print(
        f"blind_state_ok cases={len(manifest.cases)} locked={require_locked} "
        f"annotation_method={manifest.annotation_method}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

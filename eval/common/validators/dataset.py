"""Read-only cross-file validator for SEC-EVAL-1.0 XSS revisions."""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from app.services.http_normalizer import HttpNormalizer
from pydantic import ValidationError

from eval.common.schemas.models import (
    DatasetLock,
    DatasetManifest,
    SourceCatalog,
    SourceSnapshot,
)
from eval.xss.schemas.models import LegacyPilotFamilyIndex, XssCase, XssGroundTruth

NORMALIZER_ID = "app.services.http_normalizer.HttpNormalizer"
NORMALIZER_SOURCE = (
    Path(__file__).resolve().parents[3] / "backend/app/services/http_normalizer.py"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalizer_digest() -> str:
    return sha256_file(NORMALIZER_SOURCE)


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    case_count: int = 0
    input_count: int = 0

    @property
    def valid(self) -> bool:
        return not self.errors

    def require_valid(self) -> None:
        if self.errors:
            raise ValueError("Dataset validation failed: " + "; ".join(self.errors))


def _schema(path: Path, model, report: ValidationReport):
    if not path.is_file():
        report.errors.append(f"Missing file: {path.name}")
        return None
    try:
        return model.model_validate_json(path.read_bytes())
    except (ValidationError, ValueError, UnicodeError) as exc:
        # Never include Pydantic input_value: request/response may contain secrets.
        if isinstance(exc, ValidationError):
            fields = ", ".join(".".join(map(str, e["loc"])) for e in exc.errors())
            report.errors.append(f"Invalid schema {path.name}: {fields}")
        else:
            report.errors.append(f"Invalid JSON {path.name}")
        return None


def _contained(root: Path, relative: str, report: ValidationReport) -> Path | None:
    raw = Path(relative)
    if raw.is_absolute() or ".." in raw.parts or "\\" in relative:
        report.errors.append("Unsafe artifact path")
        return None
    resolved = (root / raw).resolve()
    if not resolved.is_relative_to(root.resolve()):
        report.errors.append("Artifact path escapes dataset root")
        return None
    return resolved


def _check_orphans(
    revision_dir: Path, expected: set[Path], folder: str, report: ValidationReport
) -> None:
    actual = set((revision_dir / folder).glob("*.json"))
    for path in sorted(actual - expected):
        report.errors.append(f"Orphan {folder} file: {path.name}")


def validate_family_separation(cases: list[XssCase]) -> list[str]:
    """Detect template leakage in a supplied cross-split case inventory."""
    families: dict[str, set[str]] = {}
    for case in cases:
        families.setdefault(case.scenario_family_id, set()).add(case.dataset_split)
    errors = []
    for family, splits in sorted(families.items()):
        if "main" in splits and len(splits) > 1:
            errors.append(f"Scenario family crosses main split: {family}")
    return errors


def _peer_cases(
    repository_root: Path, revision_dir: Path, report: ValidationReport
) -> list[XssCase]:
    cases = []
    xss_root = repository_root / "eval/xss"
    for split in ("dev", "pilot", "main", "prompt_example"):
        for peer_revision in (xss_root / split / "revisions").glob("*/manifest.json"):
            if peer_revision.parent.resolve() == revision_dir:
                continue
            peer = _schema(peer_revision, DatasetManifest, report)
            if peer is None:
                continue
            for entry in peer.cases:
                peer_case_path = _contained(
                    peer_revision.parent, entry.case_path, report
                )
                if peer_case_path is not None:
                    peer_case = _schema(peer_case_path, XssCase, report)
                    if peer_case is not None:
                        cases.append(peer_case)
    return cases


def _legacy_pilot_families(
    repository_root: Path, revision_dir: Path, report: ValidationReport
) -> set[str]:
    """Require an audited family map for the old pilot before main can lock."""
    pilot_lock = repository_root / "eval/pilot/ground_truth.lock.json"
    if not pilot_lock.is_file():
        return set()
    snapshot_path = revision_dir / "pilot_family_snapshot.json"
    index_path = (
        snapshot_path
        if snapshot_path.is_file()
        else repository_root / "eval/xss/pilot_family_index.json"
    )
    index = _schema(index_path, LegacyPilotFamilyIndex, report)
    if index is None:
        report.errors.append("Historical pilot family audit required before main")
        return set()
    if index.pilot_lock_sha256 != sha256_file(pilot_lock):
        report.errors.append("Historical pilot family index lock hash mismatch")
    pilot_manifest_path = repository_root / "eval/pilot/manifest.json"
    try:
        pilot_manifest = json.loads(pilot_manifest_path.read_text("utf-8"))
        expected_ids = {entry["case_id"] for entry in pilot_manifest["cases"]}
    except (OSError, ValueError, KeyError, TypeError):
        report.errors.append("Cannot read historical pilot manifest IDs")
        return set()
    if {entry.case_id for entry in index.cases} != expected_ids:
        report.errors.append("Historical pilot family index does not cover pilot")
    return {entry.scenario_family_id for entry in index.cases}


def validate_dataset(
    revision_dir: Path,
    repository_root: Path,
    *,
    catalog_path: Path | None = None,
    require_locked: bool = False,
    peer_cases: list[XssCase] | None = None,
) -> ValidationReport:
    """Inspect saved bytes; never create, rewrite, or repair an artifact."""
    revision_dir = revision_dir.resolve()
    repository_root = repository_root.resolve()
    report = ValidationReport()
    manifest_path = revision_dir / "manifest.json"
    manifest = _schema(manifest_path, DatasetManifest, report)
    if manifest is None:
        return report
    if manifest.domain != "injection" or manifest.task != "reflected_xss":
        report.errors.append("Manifest is not a reflected-XSS dataset")
    if revision_dir.name != str(manifest.dataset_revision):
        report.errors.append("Revision directory does not match manifest revision")
    if manifest.normalizer_id != NORMALIZER_ID or (
        manifest.normalizer_digest != normalizer_digest()
    ):
        report.errors.append("Normalizer identity/digest mismatch")

    rubric_path = _contained(repository_root, manifest.rubric_path, report)
    if rubric_path is not None and not rubric_path.is_file():
        report.errors.append("Missing rubric file")

    expected_cases: set[Path] = set()
    expected_gt: set[Path] = set()
    referenced_sources: set[str] = set()
    parsed_cases: list[XssCase] = []
    for entry in manifest.cases:
        case_path = _contained(revision_dir, entry.case_path, report)
        gt_path = _contained(revision_dir, entry.ground_truth_path, report)
        if case_path is None or gt_path is None:
            continue
        if case_path.parent != revision_dir / "cases" or (
            gt_path.parent != revision_dir / "ground_truth"
        ):
            report.errors.append(
                f"Case/GT path outside expected folders: {entry.case_id}"
            )
            continue
        if case_path in expected_cases or gt_path in expected_gt:
            report.errors.append("Duplicate Case/GT path in manifest")
        expected_cases.add(case_path)
        expected_gt.add(gt_path)
        case = _schema(case_path, XssCase, report)
        gt = _schema(gt_path, XssGroundTruth, report)
        if case is None or gt is None:
            continue
        report.case_count += 1
        parsed_cases.append(case)
        referenced_sources.add(case.source.source_id)
        if entry.case_id != case.case_id or entry.case_id != gt.case_id:
            report.errors.append(f"Case ID mismatch: {entry.case_id}")
        if case.dataset_split != manifest.dataset_split or (
            gt.dataset_split != manifest.dataset_split
        ):
            report.errors.append(f"Dataset split mismatch: {entry.case_id}")
        if case.schema_version != manifest.schema_version or (
            gt.schema_version != manifest.schema_version
        ):
            report.errors.append(f"Schema version mismatch: {entry.case_id}")
        if case.domain != manifest.domain or case.task != manifest.task:
            report.errors.append(f"Domain/task mismatch: {entry.case_id}")
        if sha256_file(case_path) != entry.fixture_sha256 or (
            gt.fixture_sha256 != entry.fixture_sha256
        ):
            report.errors.append(f"Fixture hash mismatch: {entry.case_id}")
        if gt.rubric_version != manifest.rubric_version or (
            gt.annotation_protocol != manifest.annotation_protocol
        ):
            report.errors.append(f"GT rubric/protocol mismatch: {entry.case_id}")
        if case.sanitization.status == "pending":
            report.errors.append(f"Sanitization pending: {entry.case_id}")
        if gt.review_status not in {"fully_reviewed", "locked"} or any(
            a.review.status != "reviewed" for a in gt.annotations
        ):
            report.errors.append(f"Human review incomplete: {entry.case_id}")
        # Common HTTP schema preserves absent/null/list representation; convert
        # only to the production payload, never rewrite saved Case bytes.
        from app.domain.models.http_transaction import HttpTransaction

        payload = case.transaction.model_dump(exclude_unset=True)
        normalized = HttpNormalizer().normalize(HttpTransaction.model_validate(payload))
        indices = {a.input_index for a in gt.annotations}
        report.input_count += len(normalized.inputs)
        if indices != set(range(len(normalized.inputs))):
            report.errors.append(f"Normalized input coverage mismatch: {entry.case_id}")
        if any("incomplete" in warning.lower() for warning in normalized.warnings):
            report.errors.append(
                f"Normalizer input enumeration incomplete: {entry.case_id}"
            )
        body = case.transaction.response.body or ""
        for annotation in gt.annotations:
            for span in annotation.spans:
                if span.offset + span.length > len(body):
                    report.errors.append(f"Evidence span outside body: {entry.case_id}")

    _check_orphans(revision_dir, expected_cases, "cases", report)
    _check_orphans(revision_dir, expected_gt, "ground_truth", report)
    if not require_locked:
        all_peer_cases = _peer_cases(repository_root, revision_dir, report)
        all_peer_cases.extend(peer_cases or [])
        report.errors.extend(validate_family_separation(parsed_cases + all_peer_cases))
    if manifest.dataset_split == "main" and not require_locked:
        legacy_families = _legacy_pilot_families(repository_root, revision_dir, report)
        for case in parsed_cases:
            if case.scenario_family_id in legacy_families:
                report.errors.append(
                    f"Scenario family overlaps historical pilot: {case.scenario_family_id}"
                )

    snapshot_path = revision_dir / "source_snapshot.json"
    source_path = snapshot_path if snapshot_path.is_file() else catalog_path
    if source_path is None:
        report.errors.append("Source snapshot or draft catalog required")
    else:
        source_model = SourceSnapshot if source_path == snapshot_path else SourceCatalog
        snapshot = _schema(source_path, source_model, report)
        if snapshot is not None:
            available = {source.source_id for source in snapshot.sources}
            if not referenced_sources <= available:
                report.errors.append("Case source missing from source inventory")
            if source_path == snapshot_path and referenced_sources != available:
                report.errors.append("Source snapshot contains unreferenced entries")

    lock_path = revision_dir / "dataset.lock.json"
    if require_locked:
        lock = _schema(lock_path, DatasetLock, report)
        if lock is not None:
            if (
                lock.dataset_id != manifest.dataset_id
                or lock.dataset_revision != manifest.dataset_revision
                or lock.schema_version != manifest.schema_version
                or lock.dataset_split != manifest.dataset_split
                or lock.rubric_version != manifest.rubric_version
                or lock.normalizer_digest != manifest.normalizer_digest
            ):
                report.errors.append("Lock identity mismatch")
            required = {manifest_path, snapshot_path, rubric_path}
            required.update(expected_cases)
            required.update(expected_gt)
            if (
                manifest.dataset_split == "main"
                and (repository_root / "eval/pilot/ground_truth.lock.json").is_file()
            ):
                required.add(repository_root / "eval/pilot/ground_truth.lock.json")
                required.add(revision_dir / "pilot_family_snapshot.json")
            required.discard(None)
            actual: set[Path] = set()
            for item in lock.artifacts:
                path = _contained(repository_root, item.path, report)
                if path is None:
                    continue
                actual.add(path)
                if not path.is_file() or sha256_file(path) != item.sha256:
                    report.errors.append(f"Locked artifact hash mismatch: {item.path}")
            if actual != required:
                report.errors.append("Lock artifact set mismatch")
    return report


def lock_dataset(
    revision_dir: Path, repository_root: Path, catalog_path: Path
) -> ValidationReport:
    """Create only source snapshot and immutable lock, refusing existing lock."""
    import os
    import tempfile
    from datetime import datetime, timezone

    from eval.common.schemas.models import (
        LOCK_VERSION,
        SCHEMA_VERSION,
        DatasetLock,
        LockedArtifact,
    )

    revision_dir = revision_dir.resolve()
    repository_root = repository_root.resolve()
    lock_path = revision_dir / "dataset.lock.json"
    if lock_path.exists():
        raise FileExistsError("Dataset lock already exists; create a new revision")
    initial = validate_dataset(revision_dir, repository_root, catalog_path=catalog_path)
    initial.require_valid()
    manifest = DatasetManifest.model_validate_json(
        (revision_dir / "manifest.json").read_bytes()
    )
    if (
        manifest.dataset_split == "main"
        and (repository_root / "eval/pilot/ground_truth.lock.json").is_file()
        and not (revision_dir / "pilot_family_snapshot.json").is_file()
    ):
        raise ValueError("Main revision needs a saved pilot family snapshot")
    cases = [
        XssCase.model_validate_json((revision_dir / e.case_path).read_bytes())
        for e in manifest.cases
    ]
    source_ids = {case.source.source_id for case in cases}
    catalog = SourceCatalog.model_validate_json(catalog_path.read_bytes())
    entries = sorted(
        (entry for entry in catalog.sources if entry.source_id in source_ids),
        key=lambda item: item.source_id,
    )
    snapshot = SourceSnapshot(schema_version=SCHEMA_VERSION, sources=entries)
    snapshot_path = revision_dir / "source_snapshot.json"
    snapshot_bytes = (snapshot.model_dump_json(indent=2) + "\n").encode("utf-8")
    if snapshot_path.exists():
        if snapshot_path.read_bytes() != snapshot_bytes:
            raise ValueError("Existing source snapshot differs; create a new revision")
    else:
        with snapshot_path.open("xb") as stream:
            stream.write(snapshot_bytes)
    second = validate_dataset(revision_dir, repository_root)
    second.require_valid()
    paths = {
        revision_dir / "manifest.json",
        snapshot_path,
        repository_root / manifest.rubric_path,
    }
    if (
        manifest.dataset_split == "main"
        and (repository_root / "eval/pilot/ground_truth.lock.json").is_file()
    ):
        paths.add(repository_root / "eval/pilot/ground_truth.lock.json")
        paths.add(revision_dir / "pilot_family_snapshot.json")
    for entry in manifest.cases:
        paths.add(revision_dir / entry.case_path)
        paths.add(revision_dir / entry.ground_truth_path)
    artifacts = [
        LockedArtifact(
            path=path.resolve().relative_to(repository_root).as_posix(),
            sha256=sha256_file(path),
        )
        for path in paths
    ]
    artifacts.sort(key=lambda item: item.path)
    lock = DatasetLock(
        lock_version=LOCK_VERSION,
        dataset_id=manifest.dataset_id,
        dataset_revision=manifest.dataset_revision,
        schema_version=SCHEMA_VERSION,
        dataset_split=manifest.dataset_split,
        rubric_version=manifest.rubric_version,
        normalizer_digest=manifest.normalizer_digest,
        locked_at=datetime.now(timezone.utc),
        artifacts=artifacts,
    )
    descriptor, temp_name = tempfile.mkstemp(
        prefix="dataset.lock.", suffix=".tmp", dir=revision_dir
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write((lock.model_dump_json(indent=2) + "\n").encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        # Hard-link creation is atomic and fails if the destination exists;
        # os.replace/os.rename could overwrite another lock in a race.
        os.link(temp_name, lock_path)
    finally:
        if Path(temp_name).exists():
            Path(temp_name).unlink()
    final = validate_dataset(revision_dir, repository_root, require_locked=True)
    final.require_valid()
    return final

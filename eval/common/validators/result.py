"""Validate raw observations against a pinned run and dataset identity."""

from eval.common.schemas.models import DatasetManifest, RunManifest
from eval.common.validators.dataset import ValidationReport
from eval.xss.schemas.models import XssCaseResult


def validate_result_links(
    result: XssCaseResult,
    run: RunManifest,
    dataset: DatasetManifest,
    *,
    run_manifest_sha256: str,
    dataset_lock_sha256: str,
    normalized_input_count: int,
) -> ValidationReport:
    """Check identity and per-input coverage without ever reading GT labels."""
    report = ValidationReport()
    entries = [item for item in dataset.cases if item.case_id == result.case_id]
    if len(entries) != 1:
        report.errors.append("Result case absent from dataset manifest")
    elif result.fixture_sha256 != entries[0].fixture_sha256:
        report.errors.append("Result fixture hash mismatch")
    if result.run_id != run.run_id or result.run_manifest_sha256 != run_manifest_sha256:
        report.errors.append("Run manifest identity mismatch")
    if (
        result.dataset_id != dataset.dataset_id
        or result.dataset_revision != dataset.dataset_revision
        or run.dataset_id != dataset.dataset_id
        or run.dataset_revision != dataset.dataset_revision
        or result.dataset_lock_sha256 != dataset_lock_sha256
        or run.dataset_lock_sha256 != dataset_lock_sha256
    ):
        report.errors.append("Dataset revision/lock identity mismatch")
    if result.status != "reserved":
        if sorted(item.input_index for item in result.inputs) != list(
            range(normalized_input_count)
        ):
            report.errors.append("Result does not cover every normalized input")
        if result.status == "failed" and not result.error_code:
            report.errors.append("Failed case needs error code")
        if result.status == "completed" and any(
            item.execution_status == "selected_not_called" for item in result.inputs
        ):
            report.errors.append("Completed case has selected input not called")
    if any(item.grounding_reason_code == "UNSPECIFIED" for item in result.inputs):
        report.warnings.append("OBSERVABILITY_GAP: grounding reason unspecified")
    report.case_count = 1 if report.valid else 0
    report.input_count = len(result.inputs)
    return report

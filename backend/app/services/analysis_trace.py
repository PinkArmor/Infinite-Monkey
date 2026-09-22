"""Safe per-request stage telemetry; never include transaction or model text."""

import logging
import re
import time
from contextvars import ContextVar

from app.parsers.grounding_reason import GroundingReason

logger = logging.getLogger("uvicorn.error")
job_id_context: ContextVar[str | None] = ContextVar("analysis_job_id", default=None)


def stage_event(
    stage: str,
    status: str,
    started: float,
    *,
    model: str | None = None,
    error_code: str | None = None,
    reason_code: GroundingReason | None = None,
    finding_count: int | None = None,
    candidate_total: int | None = None,
    candidate_kept: int | None = None,
    candidate_skipped: int | None = None,
    candidate_limit: int | None = None,
    total_occurrences: int | None = None,
    selected_occurrences: int | None = None,
    contexts_observed: tuple[str, ...] | None = None,
    contexts_selected: tuple[str, ...] | None = None,
    evidence_sampled: bool | None = None,
    extractor_truncated: bool | None = None,
) -> None:
    job_id = job_id_context.get()
    if job_id is None:
        return
    parts = [
        f"job_id={job_id}",
        f"stage={stage}",
        f"status={status}",
        f"duration_ms={round((time.perf_counter() - started) * 1000)}",
    ]
    if isinstance(model, str) and re.fullmatch(r"[A-Za-z0-9._:/-]{1,100}", model):
        # Log only safe configured identifiers, never provider output or free text.
        parts.append(f"model={model}")
    if error_code is not None:
        parts.append(f"error_code={error_code}")
    if (
        stage == "grounding"
        and status == "failed"
        and error_code == "OUTPUT_GROUNDING_FAILED"
        and isinstance(reason_code, GroundingReason)
    ):
        parts.append(f"reason_code={reason_code.value}")
    if finding_count is not None:
        parts.append(f"finding_count={finding_count}")
    for name, value in (
        ("candidate_total", candidate_total),
        ("candidate_kept", candidate_kept),
        ("candidate_skipped", candidate_skipped),
        ("candidate_limit", candidate_limit),
        ("total_occurrences", total_occurrences),
        ("selected_occurrences", selected_occurrences),
    ):
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            parts.append(f"{name}={value}")
    allowed_contexts = {
        "HTML_TEXT",
        "HTML_ATTRIBUTE",
        "JAVASCRIPT",
        "URL",
        "UNKNOWN",
    }
    for name, contexts in (
        ("contexts_observed", contexts_observed),
        ("contexts_selected", contexts_selected),
    ):
        if contexts is not None and all(
            isinstance(item, str) and item in allowed_contexts for item in contexts
        ):
            parts.append(f"{name}={','.join(sorted(set(contexts)))}")
    for name, value in (
        ("evidence_sampled", evidence_sampled),
        ("extractor_truncated", extractor_truncated),
    ):
        if isinstance(value, bool):
            parts.append(f"{name}={str(value).lower()}")
    logger.info("analysis_stage %s", " ".join(parts))

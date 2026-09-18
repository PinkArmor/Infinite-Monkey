"""Aggregate only locked main-case observations; never infer missing labels."""

from math import ceil
from statistics import median

from eval.schemas.models import AggregateMetrics, CaseResult

CLASSES = (
    "reflected_xss_candidate",
    "harmless_reflection",
    "insufficient_evidence",
)


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _latency(values: list[int]) -> dict[str, float | None]:
    if not values:
        return {"median": None, "p90": None, "min": None, "max": None}
    ordered = sorted(values)
    return {
        "median": float(median(ordered)),
        "p90": float(ordered[ceil(0.9 * len(ordered)) - 1]),
        "min": float(ordered[0]),
        "max": float(ordered[-1]),
    }


def aggregate(cases: list[CaseResult]) -> AggregateMetrics:
    """Use attempt one, except a documented external failure permits attempt two."""
    if any(case.stage != "main" for case in cases):
        raise ValueError("Pilot cases cannot enter main benchmark metrics")
    ids = [case.case_id for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate case IDs")
    commits = {case.baseline_commit for case in cases}
    if len(commits) > 1:
        raise ValueError("Mixed production baselines are not comparable")
    manifests = {case.baseline_manifest_sha256 for case in cases}
    if len(manifests) > 1:
        raise ValueError("Mixed runtime manifests are not comparable")
    rubrics = {case.rubric_version for case in cases}
    if len(rubrics) > 1:
        raise ValueError("Mixed rubric versions are not comparable")
    harness_versions = {case.evaluation_code_sha256 for case in cases}
    if len(harness_versions) > 1:
        raise ValueError("Mixed evaluation harness versions are not comparable")

    confusion = {expected: {actual: 0 for actual in CLASSES} for expected in CLASSES}
    support = {label: 0 for label in CLASSES}
    counts = {
        "gt_reflected_inputs": 0,
        "non_reflected_inputs": 0,
        "selected_gt_reflected_inputs": 0,
        "model_calls": 0,
        "valid_outputs": 0,
        "labeled_valid_outputs": 0,
        "selected_labeled_inputs": 0,
        "all_labeled_reflected_inputs": 0,
        "selected_correct": 0,
        "pipeline_correct": 0,
        "adjudicated_selected_spans": 0,
        "true_selected_spans": 0,
        "all_selected_spans": 0,
        "adjudicated_context_spans": 0,
        "correct_extractor_contexts": 0,
        "model_context_gt_calls": 0,
        "model_context_nonnull": 0,
        "model_context_correct": 0,
        "valid_classified_outputs": 0,
        "abstentions": 0,
    }
    abstention_counts = {"correct": 0, "over": 0, "under": 0}
    model_latencies: list[int] = []
    analysis_latencies: list[int] = []
    input_count = 0
    unknown_spans = 0
    zero_candidate_transactions = 0

    for case in cases:
        attempt = next(
            (item for item in case.attempts if not item.environment_failure), None
        )
        if attempt is None:
            raise ValueError(f"No usable attempt for {case.case_id}")
        analysis_latencies.append(attempt.analysis_latency_ms)
        if not any(item.selected for item in attempt.inputs):
            zero_candidate_transactions += 1
        input_count += len(attempt.inputs)
        for item in attempt.inputs:
            if item.reflected_ground_truth:
                counts["gt_reflected_inputs"] += 1
                if item.selected:
                    counts["selected_gt_reflected_inputs"] += 1
            else:
                counts["non_reflected_inputs"] += 1
            if item.model_called:
                counts["model_calls"] += 1
                if item.model_latency_ms is not None:
                    model_latencies.append(item.model_latency_ms)
            if item.model_called and item.valid_output:
                counts["valid_outputs"] += 1
                counts["valid_classified_outputs"] += 1
                if item.actual_classification == "insufficient_evidence":
                    counts["abstentions"] += 1
            if item.selected and item.expected_classification is not None:
                counts["selected_labeled_inputs"] += 1
                if item.model_called:
                    support[item.expected_classification] += 1
            if item.reflected_ground_truth and item.expected_classification is not None:
                counts["all_labeled_reflected_inputs"] += 1
            correct = (
                item.model_called
                and item.valid_output
                and attempt.http_status == 200
                and item.actual_classification == item.expected_classification
            )
            if correct and item.selected and item.expected_classification is not None:
                counts["selected_correct"] += 1
            if correct and item.reflected_ground_truth:
                counts["pipeline_correct"] += 1
            if (
                item.selected
                and item.valid_output
                and item.expected_classification is not None
                and item.actual_classification is not None
            ):
                confusion[item.expected_classification][item.actual_classification] += 1
                counts["labeled_valid_outputs"] += 1
                if item.expected_classification == "insufficient_evidence":
                    key = (
                        "correct"
                        if item.actual_classification == "insufficient_evidence"
                        else "under"
                    )
                    abstention_counts[key] += 1
                elif item.actual_classification == "insufficient_evidence":
                    abstention_counts["over"] += 1
            if item.model_called and item.expected_context is not None:
                counts["model_context_gt_calls"] += 1
                if item.valid_output and item.actual_context is not None:
                    counts["model_context_nonnull"] += 1
                    if item.actual_context == item.expected_context:
                        counts["model_context_correct"] += 1
            for span in item.observed_spans:
                if span.expected_context is not None:
                    counts["adjudicated_context_spans"] += 1
                    if span.actual_context == span.expected_context:
                        counts["correct_extractor_contexts"] += 1
            for span in item.selected_spans:
                counts["all_selected_spans"] += 1
                if span.provenance == "UNKNOWN":
                    unknown_spans += 1
                else:
                    counts["adjudicated_selected_spans"] += 1
                    if span.provenance == "TRUE_REFLECTION":
                        counts["true_selected_spans"] += 1

    per_class: dict[str, dict[str, float | int | None]] = {}
    for label in CLASSES:
        tp = confusion[label][label]
        gt = sum(confusion[label].values())
        predicted = sum(confusion[expected][label] for expected in CLASSES)
        precision = _ratio(tp, predicted)
        recall = _ratio(tp, gt)
        f1 = _ratio(2 * tp, gt + predicted)
        per_class[label] = {
            "support": support[label],
            "valid_support": gt,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    f1_values = [item["f1"] for item in per_class.values() if item["valid_support"]]
    macro_f1 = sum(f1_values) / len(f1_values) if f1_values else None
    correctly_classified = sum(confusion[label][label] for label in CLASSES)
    return AggregateMetrics(
        baseline_commit=next(iter(commits), None),
        baseline_manifest_sha256=next(iter(manifests), None),
        rubric_version=next(iter(rubrics), None),
        evaluation_code_sha256=next(iter(harness_versions), None),
        case_count=len(cases),
        input_count=input_count,
        candidate_coverage=_ratio(
            counts["selected_gt_reflected_inputs"], counts["gt_reflected_inputs"]
        ),
        valid_output_rate=_ratio(counts["valid_outputs"], counts["model_calls"]),
        classification_accuracy=_ratio(
            correctly_classified, counts["labeled_valid_outputs"]
        ),
        macro_f1=macro_f1,
        three_class_headline_eligible=all(
            support[label] >= 5 and per_class[label]["valid_support"] >= 5
            for label in CLASSES
        ),
        per_class=per_class,
        selected_input_correct_rate=_ratio(
            counts["selected_correct"], counts["selected_labeled_inputs"]
        ),
        whole_pipeline_correct_rate=_ratio(
            counts["pipeline_correct"], counts["all_labeled_reflected_inputs"]
        ),
        evidence_precision=_ratio(
            counts["true_selected_spans"], counts["adjudicated_selected_spans"]
        ),
        unknown_span_count=unknown_spans,
        unknown_span_rate=_ratio(unknown_spans, counts["all_selected_spans"]),
        extractor_context_accuracy=_ratio(
            counts["correct_extractor_contexts"],
            counts["adjudicated_context_spans"],
        ),
        model_context_accuracy=_ratio(
            counts["model_context_correct"], counts["model_context_nonnull"]
        ),
        model_context_coverage=_ratio(
            counts["model_context_nonnull"], counts["model_context_gt_calls"]
        ),
        model_context_null_rate=_ratio(
            counts["model_context_gt_calls"] - counts["model_context_nonnull"],
            counts["model_context_gt_calls"],
        ),
        abstention_rate=_ratio(
            counts["abstentions"], counts["valid_classified_outputs"]
        ),
        abstention_counts=abstention_counts,
        confusion=confusion,
        class_support=support,
        zero_candidate_transactions=zero_candidate_transactions,
        denominators=counts,
        model_latency_ms=_latency(model_latencies),
        analysis_latency_ms=_latency(analysis_latencies),
    )

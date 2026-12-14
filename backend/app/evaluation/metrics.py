"""TP/FP/FN, precision/recall/F1 and timing per vulnerability family.

Counting is per weakness name: for each case, expected and predicted weakness
sets are compared. A benign case with no prediction counts as a true negative.
"""

import math
import statistics
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from app.domain.interfaces.analyzer import Analyzer
from app.evaluation.cases import TestCase
from app.infrastructure.analyzers.composite_analyzer import is_diagnostic


@dataclass
class CaseResult:
    case_id: str
    family: str
    label: str
    expected: list[str]
    predicted: list[str]
    duration_ms: float
    error: str | None = None
    # "LLM review rejected" / "Analysis incomplete": about the run, not the target.
    diagnostics: list[str] = field(default_factory=list)

    @property
    def true_positives(self) -> int:
        return len(set(self.expected) & set(self.predicted))

    @property
    def false_positives(self) -> int:
        return len(set(self.predicted) - set(self.expected))

    @property
    def false_negatives(self) -> int:
        return len(set(self.expected) - set(self.predicted))

    @property
    def passed(self) -> bool:
        return (
            self.error is None
            and not self.diagnostics
            and set(self.expected) == set(self.predicted)
        )


@dataclass
class FamilySummary:
    family: str
    results: list[CaseResult] = field(default_factory=list)

    @property
    def tp(self) -> int:
        return sum(r.true_positives for r in self.results)

    @property
    def fp(self) -> int:
        return sum(r.false_positives for r in self.results)

    @property
    def fn(self) -> int:
        return sum(r.false_negatives for r in self.results)

    @property
    def tn(self) -> int:
        return sum(
            1
            for r in self.results
            if not r.expected and not r.predicted and not r.error and not r.diagnostics
        )

    @property
    def errors(self) -> int:
        return sum(1 for r in self.results if r.error)

    @property
    def diagnostics(self) -> int:
        return sum(len(r.diagnostics) for r in self.results)

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def f1(self) -> float | None:
        denominator = 2 * self.tp + self.fp + self.fn
        return 2 * self.tp / denominator if denominator else None

    @property
    def median_ms(self) -> float:
        return (
            statistics.median(r.duration_ms for r in self.results)
            if self.results
            else 0.0
        )

    @property
    def p95_ms(self) -> float:
        times = sorted(r.duration_ms for r in self.results)
        return times[math.ceil(len(times) * 0.95) - 1] if times else 0.0

    def report(self) -> dict[str, int | float | None]:
        """Counts are per weakness, except TN/errors and exact-match case counts."""
        return {
            "cases": len(self.results),
            "passed_cases": sum(r.passed for r in self.results),
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "errors": self.errors,
            "diagnostics": self.diagnostics,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "avg_ms": self.avg_ms,
            "median_ms": self.median_ms,
            "p95_ms": self.p95_ms,
            "max_ms": self.max_ms,
        }

    @property
    def avg_ms(self) -> float:
        times = [r.duration_ms for r in self.results]
        return sum(times) / len(times) if times else 0.0

    @property
    def max_ms(self) -> float:
        return max((r.duration_ms for r in self.results), default=0.0)


def run_case(
    case: TestCase, analyzer: Analyzer, clock: Callable[[], float] = time.perf_counter
) -> CaseResult:
    start = clock()
    error: str | None = None
    predicted: list[str] = []
    diagnostics: list[str] = []
    try:
        for finding in analyzer.analyze(case.transaction):
            target = diagnostics if is_diagnostic(finding) else predicted
            target.append(finding.weakness)
    except Exception as exc:  # recorded per case so one failure doesn't stop a run
        error = type(exc).__name__
    return CaseResult(
        case_id=case.id,
        family=case.family,
        label=case.label,
        expected=case.expected,
        predicted=predicted,
        duration_ms=(clock() - start) * 1000,
        error=error,
        diagnostics=diagnostics,
    )


def evaluate(
    cases: list[TestCase], analyzers: Mapping[str, Analyzer]
) -> dict[str, FamilySummary]:
    """Run each case through the analyzer registered for its family."""
    summaries: dict[str, FamilySummary] = {}
    for case in cases:
        if case.family not in analyzers:
            raise ValueError(f"No analyzer for family {case.family!r} ({case.id})")
        summary = summaries.setdefault(case.family, FamilySummary(case.family))
        summary.results.append(run_case(case, analyzers[case.family]))
    return summaries

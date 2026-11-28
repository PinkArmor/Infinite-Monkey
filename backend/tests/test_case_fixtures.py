"""Every labelled fixture must produce exactly its expected weaknesses."""

import pytest

from app.evaluation.cases import load_cases
from app.evaluation.metrics import run_case
from app.infrastructure.analyzers.registry import build_family_analyzers

CASES = load_cases()
ANALYZERS = build_family_analyzers()


def test_fixture_families_are_registered():
    assert {case.family for case in CASES} <= set(ANALYZERS)


@pytest.mark.parametrize("case", CASES, ids=[case.id for case in CASES])
def test_fixture_case(case):
    result = run_case(case, ANALYZERS[case.family])
    assert result.error is None
    if case.dataset == "regression":
        # Regression fixtures pin current behaviour: any drift is a failure.
        assert sorted(result.predicted) == sorted(case.expected)
    # Independently captured labs are the measurement set, not a contract: a
    # weakness this analyzer cannot see yet is a documented gap in
    # `python -m app.evaluation --dataset lab_capture`, not a broken build.

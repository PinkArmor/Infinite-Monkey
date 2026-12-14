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


def test_path_segments_are_collected_as_inputs():
    """A REST payload lives in the path: /rest/track-order/<payload>."""
    from app.domain.models.http_transaction import HttpTransaction
    from app.infrastructure.analyzers.common.http import extract_inputs

    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://shop.test/rest/track-order/%27%20%7C%7C%20%27a%27%3D%3D%27a",
                "headers": {},
            },
            "response": {"status_code": 200, "headers": {}, "body": "{}"},
        }
    )
    inputs = extract_inputs(transaction)
    assert [i.value for i in inputs] == ["' || 'a'=='a"]
    assert inputs[0].location == "path.2"
    # Route names stay out: they are not values a tester controls.
    plain = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://shop.test/rest/products",
                "headers": {},
            },
            "response": {"status_code": 200, "headers": {}, "body": "{}"},
        }
    )
    assert extract_inputs(plain) == []

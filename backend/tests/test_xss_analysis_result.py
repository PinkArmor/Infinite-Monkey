import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.domain.models.xss_analysis_result import XssAnalysisResult


@pytest.fixture
def payload():
    return json.loads(
        (Path(__file__).parent / "fixtures/xss_analysis_result.json").read_text(
            encoding="utf-8"
        )
    )


def test_valid_result_and_json_round_trip(payload):
    result = XssAnalysisResult.model_validate(payload)
    assert result.classification == "insufficient_evidence"
    assert result.parameter == "q"
    assert result.context == "HTML_ATTRIBUTE"
    assert XssAnalysisResult.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "classification",
    [
        "reflected_xss_candidate",
        "harmless_reflection",
        "insufficient_evidence",
        "no_xss",
    ],
)
def test_all_supported_classifications(payload, classification):
    payload["classification"] = classification
    assert XssAnalysisResult.model_validate(payload).classification == classification


@pytest.mark.parametrize(
    "classification",
    [
        "super dangerous bro",
        "dom_xss_candidate",
        "stored_xss_candidate",
        "NO_XSS",
        None,
    ],
)
def test_invalid_classification(payload, classification):
    payload["classification"] = classification
    with pytest.raises(ValidationError):
        XssAnalysisResult.model_validate(payload)


@pytest.mark.parametrize(
    "confidence",
    [-0.01, 1.01, float("nan"), float("inf"), float("-inf"), "0.9", True, None],
)
def test_invalid_confidence_range_finiteness_and_type(payload, confidence):
    payload["confidence"] = confidence
    with pytest.raises(ValidationError):
        XssAnalysisResult.model_validate(payload)


@pytest.mark.parametrize("confidence", [0, 0.5, 1])
def test_confidence_accepts_numeric_boundaries(payload, confidence):
    payload["confidence"] = confidence
    assert XssAnalysisResult.model_validate(payload).confidence == confidence


@pytest.mark.parametrize(
    "field",
    [
        "classification",
        "xss_type",
        "parameter",
        "context",
        "confidence",
        "evidence",
        "explanation",
        "recommendation",
    ],
)
def test_missing_required_field_is_rejected(payload, field):
    del payload[field]
    with pytest.raises(ValidationError):
        XssAnalysisResult.model_validate(payload)


def test_explicit_nulls_and_empty_evidence_are_valid(payload):
    payload.update(xss_type=None, parameter=None, context=None, evidence=[])
    result = XssAnalysisResult.model_validate(payload)
    assert result.xss_type is None
    assert result.parameter is None
    assert result.context is None
    assert result.evidence == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("xss_type", "dom"),
        ("xss_type", "stored"),
        ("parameter", 123),
        ("context", "BROWSER_EXECUTED"),
        ("context", "html_attribute"),
        ("evidence", "not-a-list"),
        ("evidence", [123]),
        ("evidence", [""]),
        ("evidence", None),
        ("explanation", 123),
        ("explanation", ""),
        ("recommendation", None),
        ("recommendation", ""),
    ],
)
def test_invalid_other_fields(payload, field, value):
    payload[field] = value
    with pytest.raises(ValidationError):
        XssAnalysisResult.model_validate(payload)


def test_unknown_fields_are_forbidden(payload):
    payload["browser_executed"] = True
    with pytest.raises(ValidationError):
        XssAnalysisResult.model_validate(payload)


def test_valid_schema_is_not_a_claim_of_grounded_evidence(payload):
    # This must be checked by the source-aware parser in AI-05, not by this schema.
    payload["parameter"] = "not_in_the_transaction"
    payload["evidence"] = ["unverified claim"]
    result = XssAnalysisResult.model_validate(payload)
    assert result.parameter == "not_in_the_transaction"

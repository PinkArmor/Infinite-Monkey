import json
from pathlib import Path

import httpx
import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssOutputJsonError,
    XssOutputSchemaError,
    XssOutputSizeError,
    XssStructuredOutputParser,
)
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder


@pytest.fixture
def source() -> XssAnalysisInput:
    transaction = HttpTransaction.model_validate_json(
        (Path(__file__).parent / "fixtures/injection_transaction.json").read_text(
            encoding="utf-8"
        )
    )
    return build_source(transaction)


@pytest.fixture
def payload() -> dict:
    return json.loads(
        (Path(__file__).parent / "fixtures/xss_analysis_result.json").read_text(
            encoding="utf-8"
        )
    )


def build_source(transaction: HttpTransaction, **extractor_options) -> XssAnalysisInput:
    normalized = HttpNormalizer().normalize(transaction)
    features = InjectionFeatureExtractor(**extractor_options).extract(normalized)
    return XssAnalysisInputBuilder().build(
        transaction, normalized, features, input_index=0
    )


def encoded(payload: dict) -> str:
    return json.dumps(payload, ensure_ascii=False)


def test_valid_output_is_parsed_validated_and_returned(source, payload):
    result = XssStructuredOutputParser().parse(encoded(payload), source)
    assert isinstance(result, XssAnalysisResult)
    assert result.classification == "insufficient_evidence"
    assert result.parameter == "q"
    assert result.context == "HTML_ATTRIBUTE"
    assert result.evidence == ['<input value="monkey">']


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   \n",
        "not JSON",
        "```json\n{}\n```",
        "{} trailing",
        "[]",
        "null",
        '"a string"',
        "NaN",
        '{"confidence": NaN}',
        '{"classification":"no_xss","classification":"reflected_xss_candidate"}',
        '{"outer":{"key":1,"key":2}}',
        "\ufeff{}",
        "[" * 1100 + "]" * 1100,
    ],
)
def test_malformed_non_object_nonstandard_or_duplicate_json_is_rejected(source, raw):
    with pytest.raises(XssOutputJsonError):
        XssStructuredOutputParser().parse(raw, source)


@pytest.mark.parametrize("raw", [None, 42, [], {}])
def test_non_string_output_is_rejected(source, raw):
    with pytest.raises(XssOutputJsonError):
        XssStructuredOutputParser().parse(raw, source)


def test_oversized_output_is_rejected_before_json_parse(source):
    parser = XssStructuredOutputParser(max_response_chars=10)
    with pytest.raises(XssOutputSizeError, match="size limit"):
        parser.parse("{" + " " * 10 + "}", source)


@pytest.mark.parametrize("limit", [0, -1])
def test_parser_rejects_nonpositive_limit(limit):
    with pytest.raises(ValueError, match="positive"):
        XssStructuredOutputParser(limit)


@pytest.mark.parametrize("limit", [True, 1.5, "10", None])
def test_parser_rejects_wrong_limit_type(limit):
    with pytest.raises(TypeError, match="integer"):
        XssStructuredOutputParser(limit)


@pytest.mark.parametrize(
    "change",
    [
        {"classification": "dom_xss_candidate"},
        {"confidence": 1.1},
        {"confidence": "0.9"},
        {"evidence": "not-a-list"},
        {"browser_executed": True},
    ],
)
def test_invalid_schema_is_rejected_separately(source, payload, change):
    payload.update(change)
    with pytest.raises(XssOutputSchemaError):
        XssStructuredOutputParser().parse(encoded(payload), source)


def test_missing_required_field_is_schema_error(source, payload):
    del payload["recommendation"]
    with pytest.raises(XssOutputSchemaError):
        XssStructuredOutputParser().parse(encoded(payload), source)


@pytest.mark.parametrize("parameter", ["username", "Q", "q ", ""])
def test_hallucinated_or_inexact_parameter_is_rejected(source, payload, parameter):
    payload["parameter"] = parameter
    with pytest.raises(XssOutputGroundingError, match="parameter"):
        XssStructuredOutputParser().parse(encoded(payload), source)


@pytest.mark.parametrize("context", ["HTML_TEXT", "JAVASCRIPT", "URL", "UNKNOWN"])
def test_context_not_present_in_source_is_rejected(source, payload, context):
    payload["context"] = context
    with pytest.raises(XssOutputGroundingError, match="context"):
        XssStructuredOutputParser().parse(encoded(payload), source)


@pytest.mark.parametrize(
    "claim",
    [
        "onclick handler executed",
        "browser exploitation confirmed",
        "monkey",
        '<input value="monkey"> ',
        '<INPUT VALUE="monkey">',
    ],
)
def test_unsupported_or_non_verbatim_evidence_is_rejected(source, payload, claim):
    payload["evidence"] = [claim]
    with pytest.raises(XssOutputGroundingError, match="evidence"):
        XssStructuredOutputParser().parse(encoded(payload), source)


def test_subset_and_repeated_grounded_excerpts_are_accepted(source, payload):
    excerpt = source.reflection.locations[0].excerpt
    payload["evidence"] = [excerpt, excerpt]
    result = XssStructuredOutputParser().parse(encoded(payload), source)
    assert result.evidence == [excerpt, excerpt]


@pytest.mark.parametrize(
    "classification",
    [
        "reflected_xss_candidate",
        "harmless_reflection",
    ],
)
def test_reflection_classification_accepts_complete_grounded_fields(
    source, payload, classification
):
    payload["classification"] = classification
    result = XssStructuredOutputParser().parse(encoded(payload), source)
    assert result.classification == classification


@pytest.mark.parametrize(
    "change",
    [
        {"xss_type": None},
        {"parameter": None},
        {"context": None},
        {"context": "UNKNOWN"},
        {"evidence": []},
    ],
)
def test_reflection_classification_requires_complete_grounding(source, payload, change):
    payload["classification"] = "reflected_xss_candidate"
    payload.update(change)
    with pytest.raises(XssOutputGroundingError):
        XssStructuredOutputParser().parse(encoded(payload), source)


def test_reflection_classification_is_rejected_without_reflection(source, payload):
    data = source.model_dump(mode="json")
    data["reflection"] = {"found": False, "locations": [], "truncated": False}
    no_reflection = XssAnalysisInput.model_validate(data)
    payload.update(
        classification="reflected_xss_candidate",
        context=None,
        evidence=[],
    )
    with pytest.raises(XssOutputGroundingError):
        XssStructuredOutputParser().parse(encoded(payload), no_reflection)


def test_no_xss_requires_no_observed_reflection_and_no_reflection_claims(
    source, payload
):
    payload.update(classification="no_xss", xss_type=None, context=None, evidence=[])
    with pytest.raises(XssOutputGroundingError, match="observed source reflection"):
        XssStructuredOutputParser().parse(encoded(payload), source)

    data = source.model_dump(mode="json")
    data["reflection"] = {"found": False, "locations": [], "truncated": False}
    no_reflection = XssAnalysisInput.model_validate(data)
    result = XssStructuredOutputParser().parse(encoded(payload), no_reflection)
    assert result.classification == "no_xss"


@pytest.mark.parametrize(
    "change",
    [
        {"xss_type": "reflected"},
        {"context": "HTML_ATTRIBUTE"},
        {"evidence": ['<input value="monkey">']},
    ],
)
def test_no_xss_rejects_claimed_reflection_details(source, payload, change):
    data = source.model_dump(mode="json")
    data["reflection"] = {"found": False, "locations": [], "truncated": False}
    no_reflection = XssAnalysisInput.model_validate(data)
    payload.update(classification="no_xss", xss_type=None, context=None, evidence=[])
    payload.update(change)
    with pytest.raises(XssOutputGroundingError):
        XssStructuredOutputParser().parse(encoded(payload), no_reflection)


def test_truncated_source_requires_insufficient_evidence(source, payload):
    data = source.model_dump(mode="json")
    data["reflection"]["truncated"] = True
    truncated = XssAnalysisInput.model_validate(data)
    payload["classification"] = "reflected_xss_candidate"
    with pytest.raises(XssOutputGroundingError, match="Truncated"):
        XssStructuredOutputParser().parse(encoded(payload), truncated)
    payload["classification"] = "insufficient_evidence"
    assert XssStructuredOutputParser().parse(encoded(payload), truncated)


def test_unknown_context_can_only_support_nonconclusive_classification(source, payload):
    data = source.model_dump(mode="json")
    data["reflection"]["locations"][0]["context"] = "UNKNOWN"
    unknown = XssAnalysisInput.model_validate(data)
    payload["context"] = "UNKNOWN"
    payload["classification"] = "reflected_xss_candidate"
    with pytest.raises(XssOutputGroundingError, match="known source context"):
        XssStructuredOutputParser().parse(encoded(payload), unknown)
    payload["classification"] = "insufficient_evidence"
    assert XssStructuredOutputParser().parse(encoded(payload), unknown)


def test_sampled_evidence_allows_grounded_candidate_but_rejects_harmless(
    source, payload
):
    data = source.model_dump(mode="json")
    data["reflection"]["observed_count"] = 2
    data["reflection"]["evidence_sampled"] = True
    sampled = XssAnalysisInput.model_validate(data)

    payload["classification"] = "reflected_xss_candidate"
    assert XssStructuredOutputParser().parse(encoded(payload), sampled)

    payload["classification"] = "harmless_reflection"
    with pytest.raises(XssOutputGroundingError, match="sampled"):
        XssStructuredOutputParser().parse(encoded(payload), sampled)


def test_candidate_must_cite_selected_evidence_matching_declared_known_context(
    source, payload
):
    data = source.model_dump(mode="json")
    unknown_excerpt = "<p>monkey</p>"
    data["reflection"]["locations"].append(
        {
            "context": "UNKNOWN",
            "offset": 40,
            "length": 6,
            "excerpt": unknown_excerpt,
        }
    )
    data["reflection"]["observed_count"] = 2
    mixed = XssAnalysisInput.model_validate(data)
    payload["classification"] = "reflected_xss_candidate"
    payload["context"] = "HTML_ATTRIBUTE"
    payload["evidence"] = [unknown_excerpt]

    with pytest.raises(XssOutputGroundingError, match="matching known context"):
        XssStructuredOutputParser().parse(encoded(payload), mixed)

    payload["evidence"] = [unknown_excerpt, source.reflection.locations[0].excerpt]
    assert XssStructuredOutputParser().parse(encoded(payload), mixed)


def test_parser_does_not_repair_model_output(source, payload):
    fenced = "```json\n" + encoded(payload) + "\n```"
    with pytest.raises(XssOutputJsonError):
        XssStructuredOutputParser().parse(fenced, source)


def test_errors_do_not_echo_raw_output_or_source(source):
    secret = "private-cookie-value"
    with pytest.raises(XssOutputJsonError) as caught:
        XssStructuredOutputParser().parse("not-json-" + secret, source)
    assert secret not in str(caught.value)

    payload = {
        "classification": "no_xss",
        "xss_type": None,
        "parameter": "hallucinated-secret-name",
        "context": None,
        "confidence": 0.5,
        "evidence": [],
        "explanation": "unknown",
        "recommendation": "review",
    }
    with pytest.raises(XssOutputGroundingError) as caught:
        XssStructuredOutputParser().parse(encoded(payload), source)
    assert "hallucinated-secret-name" not in str(caught.value)


def test_parser_never_calls_network_or_creates_finding(source, payload, monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail("AI-05 parser must not call network")

    monkeypatch.setattr(httpx.Client, "send", no_network)
    result = XssStructuredOutputParser().parse(encoded(payload), source)
    assert isinstance(result, XssAnalysisResult)
    assert result.__class__.__name__ != "Finding"


@pytest.mark.parametrize("invalid", [None, {}, "source", 1])
def test_parser_rejects_wrong_source_type(payload, invalid):
    with pytest.raises(TypeError, match="XssAnalysisInput"):
        XssStructuredOutputParser().parse(encoded(payload), invalid)

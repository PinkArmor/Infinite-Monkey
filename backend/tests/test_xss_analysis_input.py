from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder


@pytest.fixture
def transaction():
    return HttpTransaction.model_validate_json(
        (Path(__file__).parent / "fixtures/injection_transaction.json").read_text(
            encoding="utf-8"
        )
    )


def prepare(transaction, **extractor_options):
    normalized = HttpNormalizer().normalize(transaction)
    features = InjectionFeatureExtractor(**extractor_options).extract(normalized)
    return normalized, features


def build(transaction, index=0, **extractor_options):
    normalized, features = prepare(transaction, **extractor_options)
    return XssAnalysisInputBuilder().build(
        transaction, normalized, features, input_index=index
    )


def test_reflected_query_becomes_readable_typed_input_without_network(
    transaction, monkeypatch
):
    def no_network(*args, **kwargs):
        pytest.fail("AI-02 must not call network or Ollama")

    monkeypatch.setattr(httpx.Client, "send", no_network)
    result = build(transaction)
    assert result.model_dump(mode="json") == {
        "method": "POST",
        "path": "/search",
        "parameter": {
            "name": "q",
            "value": "monkey",
            "location": "query",
            "occurrence": 1,
            "path": None,
        },
        "reflection": {
            "found": True,
            "truncated": False,
            "observed_count": 1,
            "evidence_sampled": False,
            "locations": [
                {
                    "context": "HTML_ATTRIBUTE",
                    "offset": 14,
                    "length": 6,
                    "excerpt": '<input value="monkey">',
                },
            ],
        },
        "response": {"status": 200, "content_type": "text/html"},
        "warnings": [],
    }
    assert XssAnalysisInput.model_validate_json(result.model_dump_json()) == result


def test_only_selected_input_and_response_excerpt_are_exposed(transaction):
    transaction.request.url = "http://private-host/search?q=monkey&token=secret-query"
    transaction.request.header_entries = None
    transaction.request.headers = {
        "Authorization": "Bearer secret-header",
        "Cookie": "session=secret-cookie",
        "Content-Type": "application/json",
    }
    transaction.request.body = '{"password":"secret-body"}'
    transaction.response.body = '<input value="monkey">' + " " * 200 + "private-tail"
    result = build(transaction)
    serialized = result.model_dump_json()
    for excluded in [
        "private-host",
        "secret-query",
        "secret-header",
        "secret-cookie",
        "secret-body",
        "private-tail",
    ]:
        assert excluded not in serialized
    assert result.path == "/search"
    assert result.parameter.value == "monkey"


def test_duplicate_and_cross_location_inputs_remain_distinct(transaction):
    transaction.request.url = "http://lab.local/search?q=first&q=second"
    transaction.request.header_entries = None
    transaction.request.headers = {"Content-Type": "application/json"}
    transaction.request.body = '{"user":{"q":"third"}}'
    normalized, features = prepare(transaction)
    results = [
        XssAnalysisInputBuilder().build(
            transaction, normalized, features, input_index=i
        )
        for i, feature in enumerate(features.inputs)
        if feature.input.name == "q"
    ]
    assert [
        (r.parameter.value, r.parameter.location, r.parameter.occurrence)
        for r in results
    ] == [
        ("first", "query", 1),
        ("second", "query", 2),
        ("third", "json", 1),
    ]
    assert results[-1].parameter.path == '$["user"]["q"]'


def test_multiple_contexts_and_unicode_offsets_preserved(transaction):
    transaction.response.body = '🐒<p>monkey</p><input value="monkey">'
    result = build(transaction)
    assert [(r.context, r.offset) for r in result.reflection.locations] == [
        ("HTML_TEXT", 4),
        ("HTML_ATTRIBUTE", 28),
    ]


@pytest.mark.parametrize("body", ["<p>nothing</p>", None])
def test_no_observed_reflection_has_no_invented_context(transaction, body):
    transaction.response.body = body
    result = build(transaction)
    assert result.reflection.found is False
    assert result.reflection.locations == []
    assert "classification" not in result.model_dump()


def test_truncation_and_coverage_warnings_are_not_dropped(transaction):
    transaction.response.body = "monkey monkey"
    result = build(transaction, max_reflections_per_input=1)
    assert result.reflection.truncated
    assert len(result.reflection.locations) == 1
    assert any("Reflection limit" in warning for warning in result.warnings)
    skipped = build(transaction, max_body_chars=1)
    assert not skipped.reflection.found
    assert any("skipped" in warning for warning in skipped.warnings)


def test_unrelated_short_header_truncation_does_not_warn_selected_query(transaction):
    transaction.request.header_entries = None
    transaction.request.headers = {"Upgrade-Insecure-Requests": "1"}
    transaction.response.body = "<p>monkey</p><div>" + "1" * 25 + "</div>"

    result = build(transaction)

    assert result.parameter.location == "query"
    assert result.reflection.truncated is False
    assert not any("Reflection limit" in warning for warning in result.warnings)


def test_legacy_origin_remains_unknown(transaction):
    transaction.request.parameters = {"legacy": "marker"}
    normalized, features = prepare(transaction)
    index = next(i for i, f in enumerate(features.inputs) if f.input.name == "legacy")
    result = XssAnalysisInputBuilder().build(
        transaction, normalized, features, input_index=index
    )
    assert result.parameter.location == "unknown"
    assert any("Legacy" in warning for warning in result.warnings)


@pytest.mark.parametrize("index", [-1, 100, True, "0"])
def test_invalid_selection_is_rejected(transaction, index):
    normalized, features = prepare(transaction)
    with pytest.raises(ValueError, match="input_index"):
        XssAnalysisInputBuilder().build(
            transaction, normalized, features, input_index=index
        )


def test_mixed_transaction_or_feature_source_is_rejected(transaction):
    normalized, features = prepare(transaction)
    wrong = transaction.model_copy(deep=True)
    wrong.request.url = "http://lab.local/other?q=monkey"
    with pytest.raises(ValueError, match="disagree"):
        XssAnalysisInputBuilder().build(wrong, normalized, features, input_index=0)
    other_features = replace(features, inputs=list(reversed(features.inputs)))
    with pytest.raises(ValueError, match="disagree"):
        XssAnalysisInputBuilder().build(
            transaction, normalized, other_features, input_index=0
        )


def test_unmatched_reflection_is_rejected(transaction):
    normalized, features = prepare(transaction)
    first = features.inputs[0]
    bad_match = replace(first.reflection_locations[0], offset=0)
    bad_features = replace(
        features,
        inputs=[
            replace(first, reflection_locations=[bad_match]),
            *features.inputs[1:],
        ],
    )
    with pytest.raises(ValueError, match="Reflection does not match"):
        XssAnalysisInputBuilder().build(
            transaction, normalized, bad_features, input_index=0
        )


def test_unknown_context_and_invalid_model_fields(transaction):
    transaction.response.headers["Content-Type"] = "application/json"
    result = build(transaction)
    assert result.reflection.locations[0].context == "UNKNOWN"
    invalid = result.model_dump()
    invalid["reflection"]["found"] = False
    with pytest.raises(ValidationError):
        XssAnalysisInput.model_validate(invalid)
    extra = result.model_dump()
    extra["raw_transaction"] = {}
    with pytest.raises(ValidationError):
        XssAnalysisInput.model_validate(extra)

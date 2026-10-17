"""INPUT-02 correlation facts and XSS candidate enrichment."""

import json
from dataclasses import asdict

import pytest

from app.classification.input_semantics import InputSemanticClassifier
from app.classification.vulnerability_candidates import VulnerabilityCandidateEngine
from app.correlation.reflection import InputResponseCorrelator
from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.context import build_analysis_context_preview


def transaction(
    *,
    url="https://lab.test/search?q=monkey",
    body="<p>monkey</p>",
    content_type="text/html",
    method="GET",
    request_body=None,
    request_content_type=None,
):
    request_headers = (
        [{"name": "Content-Type", "value": request_content_type}]
        if request_content_type
        else []
    )
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": url,
                "header_entries": request_headers,
                "body": request_body,
            },
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": content_type}],
                "body": body,
            },
        }
    )


def correlation(tx, name="q", occurrence=1, location="QUERY"):
    observation = TargetObservationBuilder().build(tx)
    result = InputResponseCorrelator().correlate(observation)
    return next(
        item
        for item in result.correlations
        if item.input.name == name
        and item.input.occurrence == occurrence
        and item.input.location == location
    )


def xss_candidate(tx, name="q"):
    context = build_analysis_context_preview(tx)
    return next(
        item
        for item in context.candidates.candidates
        if item.input.name == name and item.vulnerability == "XSS"
    )


@pytest.mark.parametrize(
    ("body", "expected", "priority"),
    [
        ("<p>monkey</p>", "HTML_TEXT", "MEDIUM"),
        ('<input value="monkey">', "HTML_ATTRIBUTE", "HIGH"),
        ('<script>const q = "monkey";</script>', "JAVASCRIPT", "HIGH"),
        ("<title>monkey</title>", "HTML_TEXT", "MEDIUM"),
    ],
)
def test_meaningful_exact_html_reflection_prioritizes_xss(body, expected, priority):
    tx = transaction(body=body)
    item = correlation(tx)
    assert item.reflection_status == "OBSERVED_REFLECTION"
    assert len(item.occurrences) == 1
    occurrence = item.occurrences[0]
    assert (occurrence.match_type, occurrence.significance, occurrence.context) == (
        "EXACT",
        "MEANINGFUL",
        expected,
    )
    assert occurrence.response_offset_start == body.index("monkey")
    assert xss_candidate(tx).priority == priority


def test_meaningful_exact_html_text_reflection_does_not_raise_xss_above_medium():
    candidate = xss_candidate(transaction(body="<p>Search results for monkey</p>"))
    assert candidate.priority == "MEDIUM"
    assert "xss.html_text_reflection" in candidate.matched_rule_ids
    assert "REFLECTED" in candidate.supporting_signals
    assert "HTML_TEXT_CONTEXT" in candidate.supporting_signals


def test_json_string_and_plain_text_are_observed_without_high_xss_priority():
    for body, content_type, expected in [
        ('{"query":"monkey"}', "application/json", "JSON_STRING"),
        ("monkey", "text/plain", "PLAIN_TEXT"),
    ]:
        tx = transaction(body=body, content_type=content_type)
        assert correlation(tx).occurrences[0].context == expected
        assert xss_candidate(tx).priority == "MEDIUM"


def test_multiple_reflections_preserve_every_context():
    body = '<p>monkey</p><input value="monkey"><script>const q = "monkey";</script>'
    item = correlation(transaction(body=body))
    assert [match.context for match in item.occurrences] == [
        "HTML_TEXT",
        "HTML_ATTRIBUTE",
        "JAVASCRIPT",
    ]
    assert [match.response_offset_start for match in item.occurrences] == [
        index
        for index in (
            body.index("monkey"),
            body.index("monkey", 4),
            body.rindex("monkey"),
        )
    ]


def test_duplicate_different_values_map_to_correct_occurrence():
    tx = transaction(url="https://lab.test/?id=123&id=456", body="<p>456</p>")
    first = correlation(tx, "id", 1)
    second = correlation(tx, "id", 2)
    assert first.reflection_status == "NOT_OBSERVED"
    assert not first.occurrences
    assert second.input.occurrence == 2
    assert second.occurrences[0].significance == "WEAK"


@pytest.mark.parametrize(
    "url",
    [
        "https://lab.test/?q=monkey&q=monkey",
        "https://lab.test/?q=monkey&search=monkey",
    ],
)
def test_same_value_inputs_share_ambiguity_and_do_not_boost_xss(url):
    tx = transaction(url=url)
    result = InputResponseCorrelator().correlate(TargetObservationBuilder().build(tx))
    reflected = [item for item in result.correlations if item.occurrences]
    assert len(reflected) == 2
    assert {item.resolution for item in reflected} == {"AMBIGUOUS_SHARED_VALUE"}
    assert len({item.ambiguity_group for item in reflected}) == 1
    assert "monkey" not in reflected[0].ambiguity_group
    assert xss_candidate(tx).priority == "MEDIUM"


def test_nested_json_input_keeps_path():
    tx = transaction(
        url="https://lab.test/api",
        method="POST",
        request_content_type="application/json",
        request_body='{"user":{"name":"pinkarmor"}}',
        body="<p>pinkarmor</p>",
    )
    item = correlation(tx, "name", location="JSON")
    assert item.input.path == '$["user"]["name"]'
    assert item.occurrences[0].significance == "MEANINGFUL"


def test_secret_value_is_not_matched_or_exposed():
    secret = "SECRET123"
    tx = transaction(
        url=f"https://lab.test/?access_token={secret}&q=monkey",
        body=f"<p>{secret}</p><p>monkey</p>",
    )
    context = build_analysis_context_preview(tx)
    token = next(
        item
        for item in context.correlations.correlations
        if item.input.name == "access_token"
    )
    assert token.reflection_status == "SKIPPED_SENSITIVE"
    assert not token.occurrences
    assert secret not in json.dumps(asdict(context))


def test_short_numeric_reflection_is_weak_and_does_not_create_xss_high():
    tx = transaction(url="https://lab.test/?q=1", body="<p>1 1 1 1</p>")
    item = correlation(tx)
    assert item.occurrences
    assert all(match.significance == "WEAK" for match in item.occurrences)
    assert xss_candidate(tx).priority == "MEDIUM"


def test_generic_path_navigation_does_not_create_xss_but_query_name_does():
    tx = transaction(
        url="https://lab.test/dvwa/vulnerabilities/xss_r/?name=monkey",
        body=(
            '<a href="../../vulnerabilities/xss_r/">XSS reflected</a>'
            '<input value="monkey">'
        ),
    )
    preview = build_analysis_context_preview(tx)
    assert any(
        item.input.location == "PATH" and item.occurrences
        for item in preview.correlations.correlations
    )
    assert not any(
        item.vulnerability == "XSS" and item.input.location == "PATH"
        for item in preview.candidates.candidates
    )
    query = next(
        item
        for item in preview.candidates.candidates
        if item.vulnerability == "XSS" and item.input.name == "name"
    )
    assert query.input.location == "QUERY"
    assert query.priority == "HIGH"


@pytest.mark.parametrize(
    ("request_content_type", "request_body", "location"),
    [
        ("application/x-www-form-urlencoded", "name=monkey", "FORM"),
        ("application/json", '{"name":"monkey"}', "JSON"),
    ],
)
def test_generic_form_and_json_input_can_create_high_xss_candidate(
    request_content_type, request_body, location
):
    tx = transaction(
        url="https://lab.test/submit",
        method="POST",
        request_content_type=request_content_type,
        request_body=request_body,
        body='<input value="monkey">',
    )
    candidates = build_analysis_context_preview(tx).candidates.candidates
    matched = [
        item
        for item in candidates
        if item.vulnerability == "XSS"
        and item.input.location == location
        and item.input.name == "name"
    ]
    assert len(matched) == 1
    assert matched[0].priority == "HIGH"


def test_semantically_relevant_path_can_still_be_xss_candidate():
    from app.classification.models import InputReference, InputSemantic
    from app.classification.vulnerability_candidates import _enrich_xss
    from app.correlation.models import InputResponseCorrelation, ReflectionOccurrence

    reference = InputReference("3", "PATH", 1, "/segments/3")
    semantic = InputSemantic(reference, ("USER_CONTROLLED", "SEARCH_LIKE"), ())
    occurrence = ReflectionOccurrence(
        10,
        16,
        "EXACT",
        "MEANINGFUL",
        "HTML_ATTRIBUTE",
        None,
        '<input value="monkey">',
        0,
    )
    correlation = InputResponseCorrelation(
        reference, "OBSERVED_REFLECTION", "UNAMBIGUOUS", None, (occurrence,)
    )
    result = _enrich_xss([], semantic, correlation)
    assert len(result) == 1
    assert result[0].priority == "HIGH"


@pytest.mark.parametrize(
    ("value", "body", "content_type", "kind"),
    [
        ("%3Cabc%3E", "<p>&lt;abc&gt;</p>", "text/html", "HTML_ENCODED"),
        ("hello+world", "<p>hello%20world</p>", "text/html", "URL_ENCODED"),
        ("foo%22bar", '{"query":"foo\\"bar"}', "application/json", "JSON_ESCAPED"),
    ],
)
def test_single_layer_encoded_match_is_audited_not_high(
    value, body, content_type, kind
):
    tx = transaction(
        url=f"https://lab.test/?q={value}", body=body, content_type=content_type
    )
    item = correlation(tx)
    assert item.occurrences[0].match_type == kind
    assert xss_candidate(tx).priority == "MEDIUM"
    assert "encoded form" in " ".join(xss_candidate(tx).reasons)


def test_html_entities_keep_encoded_reflection_in_html_text_context():
    tx = transaction(url="https://lab.test/?q=%3Cabc%3E", body="<p>&lt;abc&gt;</p>")
    item = correlation(tx)
    assert item.occurrences[0].match_type == "HTML_ENCODED"
    assert item.occurrences[0].context == "HTML_TEXT"
    assert xss_candidate(tx).priority == "MEDIUM"


def test_url_attribute_preserves_subcontext_and_creates_medium_xss():
    tx = transaction(
        url="https://lab.test/go?url=https%3A%2F%2Fexample.com",
        body='<a href="https://example.com">continue</a>',
    )
    item = correlation(tx, "url")
    assert [(hit.context, hit.subcontext) for hit in item.occurrences] == [
        ("HTML_ATTRIBUTE", "URL")
    ]
    context = build_analysis_context_preview(tx)
    matches = {
        item.vulnerability: item
        for item in context.candidates.candidates
        if item.input.name == "url"
    }
    assert matches["XSS"].priority == "MEDIUM"
    assert matches["SSRF"].priority == "MEDIUM"


def test_generic_query_url_attribute_reflection_is_medium_not_high():
    tx = transaction(
        url="https://lab.test/?name=monkey",
        body='<a href="monkey">continue</a>',
    )
    item = correlation(tx, "name")
    assert [
        (hit.match_type, hit.significance, hit.subcontext) for hit in item.occurrences
    ] == [("EXACT", "MEANINGFUL", "URL")]
    assert xss_candidate(tx, "name").priority == "MEDIUM"


def test_json_script_data_is_not_javascript():
    tx = transaction(
        body='<script type="application/ld+json">{"query":"monkey"}</script>'
    )
    assert correlation(tx).occurrences[0].context == "JSON_STRING"
    assert xss_candidate(tx).priority == "MEDIUM"


def test_tail_match_keeps_original_offset_and_unscanned_middle_is_unknown():
    marker = "pinkarmor"
    body = "<p>start</p>" + ("x" * 400_000) + f"<p>{marker}</p>"
    tail = transaction(url=f"https://lab.test/?q={marker}", body=body)
    item = correlation(tail)
    assert item.occurrences[0].response_offset_start == body.index(marker)
    assert item.occurrences[0].context == "UNKNOWN"
    assert item.occurrences[0].segment_index == 1
    assert (
        "response_body_scan_truncated"
        in build_analysis_context_preview(tail).observation["warnings"]
    )

    middle = "<p>start</p>" + ("x" * 200_000) + marker + ("y" * 200_000)
    tx = transaction(url=f"https://lab.test/?q={marker}", body=middle)
    absent = correlation(tx)
    assert absent.reflection_status == "NOT_OBSERVED_IN_SCANNED_REGION"
    assert not absent.occurrences


def test_non_xss_candidates_survive_no_reflection():
    tx = transaction(url="https://lab.test/?id=123", body="<p>nothing relevant</p>")
    result = build_analysis_context_preview(tx).candidates
    candidates = {
        item.vulnerability: item
        for item in result.candidates
        if item.input.name == "id"
    }
    assert candidates["SQL_INJECTION"].priority == "MEDIUM"
    assert candidates["IDOR"].priority == "MEDIUM"


def test_reflection_cap_and_preview_coverage_are_bounded():
    tx = transaction(body="<p>monkey</p>" * 50)
    item = correlation(tx)
    assert len(item.occurrences) == 32
    assert item.observed_in_scanned_regions == 50
    assert item.truncated
    preview = build_analysis_context_preview(tx)
    assert preview.preview_lists["correlations.occurrences"].original_count == 32
    assert len(preview.correlations.correlations[0].occurrences) == 32
    assert all(
        len(hit.excerpt) <= 160
        for row in preview.correlations.correlations
        for hit in row.occurrences
    )


def test_long_exact_run_does_not_hide_earlier_encoded_match():
    tx = transaction(
        url="https://lab.test/?q=%3Cabc%3E",
        body="<p>&lt;abc&gt;</p>" + "<p><abc></p>" * 80,
    )
    item = correlation(tx)
    assert item.occurrences[0].match_type == "HTML_ENCODED"
    assert item.occurrences[0].response_offset_start == 3
    assert item.truncated


def test_late_javascript_context_survives_correlation_cap():
    body = "<p>monkey</p>" * 40 + '<script>const q = "monkey";</script>'
    item = correlation(transaction(body=body))
    assert item.observed_in_scanned_regions == 41
    assert len(item.occurrences) == 32
    assert any(hit.context == "JAVASCRIPT" for hit in item.occurrences)


def test_url_reflection_does_not_change_ssrf_or_redirect_priority():
    tx = transaction(
        url="https://lab.test/go?url=https%3A%2F%2Fexample.com",
        body='<a href="https://example.com">continue</a>',
    )
    observation = TargetObservationBuilder().build(tx)
    semantics = InputSemanticClassifier().classify(observation)
    baseline = {
        item.vulnerability: item
        for item in VulnerabilityCandidateEngine()
        .generate(observation, semantics)
        .candidates
        if item.input.name == "url"
    }
    candidates = {
        item.vulnerability: item
        for item in build_analysis_context_preview(tx).candidates.candidates
        if item.input.name == "url"
    }
    assert candidates["SSRF"] == baseline["SSRF"]
    assert "OPEN_REDIRECT" not in candidates
    assert candidates["XSS"].priority == "MEDIUM"


def test_non_javascript_script_does_not_raise_xss_priority():
    tx = transaction(body='<script type="text/template">monkey</script>')
    assert correlation(tx).occurrences[0].context == "SCRIPT"
    assert xss_candidate(tx).priority == "MEDIUM"

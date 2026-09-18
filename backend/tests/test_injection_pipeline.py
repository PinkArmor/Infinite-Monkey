import pytest
from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.features.reflection_context_classifier import ReflectionContextClassifier
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.main import create_app
from app.services.http_normalizer import HttpNormalizer


def transaction(
    url="http://lab.local/search?q=monkey",
    body=None,
    headers=None,
    response="<input value='monkey'>",
    **request_fields,
):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": url,
                "body": body,
                "headers": headers or {},
                **request_fields,
            },
            "response": {
                "status_code": 200,
                "body": response,
                "headers": {
                    "Content-Type": "text/html",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'self'",
                },
            },
        }
    )


def test_query_form_duplicates_blank_and_single_decode():
    result = HttpNormalizer().normalize(
        transaction(
            url="http://lab.local/a%2Fb?q=one&q=two&empty=&encoded=%2527&plus=a+b",
            body="q=three&q=four",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            parameters={"q": "lossy"},
        )
    )
    assert [
        (p.value, p.location, p.occurrence) for p in result.inputs if p.name == "q"
    ] == [
        ("one", "query", 1),
        ("two", "query", 2),
        ("three", "form", 1),
        ("four", "form", 2),
    ]
    assert next(p.value for p in result.inputs if p.name == "encoded") == "%27"
    assert next(p.value for p in result.inputs if p.name == "empty") == ""
    assert next(p.value for p in result.inputs if p.name == "plus") == "a b"
    assert next(p.value for p in result.inputs if p.location == "path") == "a/b"


def test_nested_json_arrays_duplicate_keys_and_types():
    normalized = HttpNormalizer().normalize(
        transaction(
            body='{"user":{"id":123,"q":"one","q":"two"},"a":[true,null,"%27"]}',
            headers={"CONTENT-TYPE": "application/problem+json; charset=utf-8"},
        )
    )
    inputs = [p for p in normalized.inputs if p.location == "json"]
    assert [(p.path, p.value) for p in inputs] == [
        ('$["user"]["id"]', "123"),
        ('$["user"]["q"]', "one"),
        ('$["user"]["q"]', "two"),
        ('$["a"][0]', "true"),
        ('$["a"][1]', "null"),
        ('$["a"][2]', "%27"),
    ]
    assert [p.occurrence for p in inputs if p.name == "q"] == [1, 2]


def test_header_list_is_authoritative_and_cookie_duplicates_are_not_decoded():
    normalized = HttpNormalizer().normalize(
        transaction(
            headers={"Cookie": "q=wrong"},
            header_entries=[
                {"name": "Cookie", "value": "q=one; q=%27+two"},
                {"name": "cookie", "value": "q=three"},
            ],
        )
    )
    assert [
        (p.value, p.occurrence) for p in normalized.inputs if p.location == "cookie"
    ] == [
        ("one", 1),
        ("%27+two", 2),
        ("three", 3),
    ]
    assert [p.occurrence for p in normalized.inputs if p.location == "header"] == [1, 2]
    empty = HttpNormalizer().normalize(
        transaction(headers={"Cookie": "q=wrong"}, header_entries=[])
    )
    assert not any(p.location == "cookie" for p in empty.inputs)


@pytest.mark.parametrize(
    "body,content_type",
    [
        ('{"q":', "application/json"),
        ('{"q":NaN}', "application/json"),
        ("<xml/>", "application/xml"),
        ("query { user }", "application/graphql"),
        ("--boundary", "multipart/form-data"),
    ],
)
def test_invalid_or_unsupported_body_is_explicit(body, content_type):
    result = HttpNormalizer().normalize(
        transaction(body=body, headers={"Content-Type": content_type})
    )
    assert result.warnings
    assert not any(p.location in {"json", "form"} for p in result.inputs)


def test_legacy_map_has_unknown_origin_and_limits_are_visible():
    result = HttpNormalizer().normalize(transaction(parameters={"old": "value"}))
    assert next(p.location for p in result.inputs if p.name == "old") == "unknown"
    assert result.warnings
    limited = HttpNormalizer(max_inputs=1).normalize(transaction())
    assert len(limited.inputs) == 1
    assert limited.warnings
    oversized = HttpNormalizer(max_body_chars=1).normalize(
        transaction(body='{"q":"a"}', headers={"Content-Type": "application/json"})
    )
    assert oversized.warnings


@pytest.mark.parametrize(
    "body,expected",
    [
        ("<div>monkey</div>", "HTML_TEXT"),
        ('<input value="monkey">', "HTML_ATTRIBUTE"),
        ("<input value='monkey'>", "HTML_ATTRIBUTE"),
        ("<input value=monkey>", "HTML_ATTRIBUTE"),
        ('<a href="/monkey">go</a>', "URL"),
        ("<button onclick=\"log('monkey')\">go</button>", "JAVASCRIPT"),
        ('<script>var name = "monkey";</script>', "JAVASCRIPT"),
        ('<script type="application/json">{"q":"monkey"}</script>', "UNKNOWN"),
        ("<!-- monkey -->", "UNKNOWN"),
        ("<style>.monkey {}</style>", "UNKNOWN"),
        ('<iframe srcdoc="monkey"></iframe>', "UNKNOWN"),
        ("<textarea><input value='monkey'></textarea>", "UNKNOWN"),
        ("<monkey></monkey>", "UNKNOWN"),
    ],
)
def test_contexts(body, expected):
    assert (
        ReflectionContextClassifier(body, "text/html").classify(body.index("monkey"), 6)
        == expected
    )


def test_original_unicode_offsets_boundary_and_non_html():
    body = "🐒\n<div>monkey</div>"
    classifier = ReflectionContextClassifier(body, "text/html")
    assert classifier.classify(7, 6) == "HTML_TEXT"
    assert classifier.classify(7, 7) == "UNKNOWN"
    assert classifier.classify(-1, 1) == "UNKNOWN"
    assert (
        ReflectionContextClassifier(body, "application/json").classify(7, 6)
        == "UNKNOWN"
    )


def test_features_keep_each_input_all_contexts_and_response_metadata():
    body = '<p>monkey</p><input value="monkey"><a href="/monkey">go</a>'
    result = InjectionFeatureExtractor().extract(
        HttpNormalizer().normalize(
            transaction(
                url="http://lab.local/search?q=monkey&q=monkey&empty=&safe=nothing",
                response=body,
            )
        )
    )
    query = [f for f in result.inputs if f.input.name == "q"]
    assert len(query) == 2
    assert all(f.reflected for f in query)
    assert [r.context for r in query[0].reflection_locations] == [
        "HTML_TEXT",
        "HTML_ATTRIBUTE",
        "URL",
    ]
    for match in query[0].reflection_locations:
        assert body[match.offset : match.offset + match.length] == "monkey"
    assert not next(f for f in result.inputs if f.input.name == "empty").reflected
    assert not next(f for f in result.inputs if f.input.name == "safe").reflected
    assert result.response.content_type == "text/html"
    assert result.response.body_length == len(body)


def test_literal_only_and_truncation():
    normalized = HttpNormalizer().normalize(
        transaction(url="http://lab.local/?q=%3Cmonkey%3E", response="&lt;monkey&gt;")
    )
    assert not InjectionFeatureExtractor().extract(normalized).inputs[0].reflected
    normalized = HttpNormalizer().normalize(
        transaction(response="monkey monkey monkey")
    )
    result = InjectionFeatureExtractor(max_reflections_per_input=2).extract(normalized)
    assert result.inputs[0].truncated
    assert len(result.inputs[0].reflection_locations) == 2
    assert result.warnings
    skipped = InjectionFeatureExtractor(max_body_chars=1).extract(normalized)
    assert skipped.warnings and not skipped.inputs[0].reflected


def test_short_query_sample_keeps_visible_whole_token_after_markup_noise():
    body = '<div data-x="' + "a" * 25 + "\"></div><h1>5 search results for 'a'</h1>"
    normalized = HttpNormalizer().normalize(
        transaction(url="http://lab.local/?search=a", response=body)
    )

    feature = InjectionFeatureExtractor().extract(normalized).inputs[0]

    assert feature.truncated
    assert feature.reflection_locations[0].offset == body.index("'a'") + 1
    assert feature.reflection_locations[0].context == "HTML_TEXT"


def test_api_vertical_slice_attribute_and_duplicate_cookie_evidence():
    payload = transaction(
        header_entries=[
            {"name": "Cookie", "value": "q=monkey; q=monkey"},
        ]
    ).model_dump()
    with TestClient(create_app(RuleAnalyzer())) as client:
        response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    findings = response.json()["findings"]
    assert len(findings) == 3
    assert all(f["severity"] == "info" and f["cwe"] is None for f in findings)
    evidence = "\n".join(f["evidence"][0]["description"] for f in findings)
    assert "query:'q' occurrence=1" in evidence
    assert "cookie:'q' occurrence=2" in evidence
    assert "context=HTML_ATTRIBUTE" in evidence
    assert all("not confirmed XSS" in f["explanation"] for f in findings)


def test_incomplete_analysis_visible_in_existing_finding_contract():
    findings = RuleAnalyzer(normalizer=HttpNormalizer(max_inputs=1)).analyze(
        transaction()
    )
    assert any(f.weakness == "Injection analysis coverage limited" for f in findings)


def test_json_numeric_spelling_is_preserved_for_literal_matching():
    result = HttpNormalizer().normalize(
        transaction(
            body='{"exponent":1e3,"negative":-0,"decimal":1.00}',
            headers={"Content-Type": "application/json"},
        )
    )
    assert [p.value for p in result.inputs if p.location == "json"] == [
        "1e3",
        "-0",
        "1.00",
    ]


def test_response_duplicate_headers_control_metadata_without_lossy_map():
    captured = transaction().model_dump()
    captured["response"]["header_entries"] = [
        {"name": "Content-Type", "value": "application/json"},
    ]
    normalized = HttpNormalizer().normalize(HttpTransaction.model_validate(captured))
    assert normalized.content_type == "application/json"
    result = InjectionFeatureExtractor().extract(normalized)
    assert result.inputs[0].reflection_locations[0].context == "UNKNOWN"


def test_conflicting_content_types_do_not_guess_html():
    captured = transaction().model_dump()
    captured["response"]["header_entries"] = [
        {"name": "Content-Type", "value": "text/html"},
        {"name": "content-type", "value": "application/json"},
    ]
    normalized = HttpNormalizer().normalize(HttpTransaction.model_validate(captured))
    assert normalized.content_type == ""
    assert normalized.warnings


def test_overlapping_reflections_and_json_depth_limit():
    normalized = HttpNormalizer().normalize(
        transaction(
            url="http://lab.local/?q=aaa",
            response="aaaa",
        )
    )
    result = InjectionFeatureExtractor().extract(normalized)
    assert [m.offset for m in result.inputs[0].reflection_locations] == [0, 1]
    deep = HttpNormalizer().normalize(
        transaction(
            body="[" * 70 + '"monkey"' + "]" * 70,
            headers={"Content-Type": "application/json"},
        )
    )
    assert any("depth limit" in w for w in deep.warnings)

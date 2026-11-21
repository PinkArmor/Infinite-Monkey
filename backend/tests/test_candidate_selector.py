import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.features.candidate_selector import CandidateSelector
from app.features.injection_feature_extractor import (
    InjectionFeatureExtractor,
    InjectionFeatures,
    InputFeature,
    Reflection,
    ResponseMetadata,
)
from app.features.reflection_context_classifier import ReflectionContext
from app.services.http_normalizer import HttpNormalizer


def _features(url: str, body: str, headers: dict[str, str] | None = None):
    transaction = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": url, "headers": headers or {}},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": body,
            },
        }
    )
    return InjectionFeatureExtractor().extract(HttpNormalizer().normalize(transaction))


def _input_feature(
    location: InputLocation,
    value: str,
    context: ReflectionContext,
    offset: int = 10,
) -> InputFeature:
    return InputFeature(
        NormalizedInput("marker", value, location, 1),
        [Reflection(offset, len(value), context, "irrelevant")],
    )


def test_short_header_html_text_is_filtered():
    selection = CandidateSelector().select(
        _features("http://lab.local/", "<p>none</p>", {"Sec-Fetch-Site": "none"})
    )

    assert selection.candidate_total == 1
    assert selection.candidate_kept == 0
    assert selection.decisions[0].score.total == 6


def test_distinctive_header_attribute_reflection_is_kept():
    selection = CandidateSelector().select(
        _features(
            "http://lab.local/",
            '<div data-trace="infinite-monkey-7f91c2">',
            {"X-Trace": "infinite-monkey-7f91c2"},
        )
    )

    assert selection.candidate_kept == 1
    assert selection.kept[0].score.total == 9


def test_short_primary_with_truncated_scattered_text_remains_eligible():
    selection = CandidateSelector().select(
        _features(
            "http://lab.local/?search=a",
            "<h1>5 search results for 'a'</h1>" + "<p>a</p>" * 30,
        )
    )

    assert selection.candidate_kept == 1
    assert selection.kept[0].score.concentration_score == 0
    assert selection.kept[0].score.noise_penalty == -3
    assert selection.kept[0].score.total == 3


def test_ambiguous_short_primary_text_match_may_be_kept():
    selection = CandidateSelector().select(
        _features("http://lab.local/?x=a", "<p>a</p>")
    )

    assert selection.candidate_kept == 1
    assert selection.kept[0].score.total == 8


def test_no_literal_reflection_has_no_candidates():
    selection = CandidateSelector().select(
        _features("http://lab.local/?q=monkey", "<p>no matching value</p>")
    )

    assert selection.candidate_total == 0
    assert selection.kept == ()


def test_static_navigation_route_does_not_become_xss_candidate():
    features = _features(
        "https://lab.test/dvwa/vulnerabilities/xss_r/?name=ngay+29%2F09",
        (
            "<li onclick=\"window.location='../../vulnerabilities/xss_r/'\">"
            '<a href="../../vulnerabilities/xss_r/">XSS reflected</a></li>'
            "<pre>Hello ngay 29/09</pre>"
        ),
    )
    selection = CandidateSelector().select(features)
    kept = [features.inputs[item.input_index].input for item in selection.kept]

    assert [(item.location, item.name) for item in kept] == [
        (InputLocation.QUERY, "name")
    ]


def test_blog_route_word_and_short_post_id_are_not_xss_candidates():
    features = _features(
        "https://lab.test/post?postId=2",
        (
            "<div class='blog-post'></div><form action='/post/comment'>"
            "<input name='postId' value='2'><p>posts</p><p>2 hours</p>"
            "<img src='/image/blog/posts/55.jpg'></form>"
        ),
    )
    selection = CandidateSelector().select(features)
    kept = [features.inputs[item.input_index].input for item in selection.kept]

    assert kept == []


def test_path_reflected_in_html_text_is_still_a_candidate():
    features = _features(
        "https://lab.test/users/marker123",
        '<a href="/users/marker123">profile</a><h1>marker123</h1>',
    )
    selection = CandidateSelector().select(features)
    kept = [features.inputs[item.input_index].input for item in selection.kept]

    assert any(
        item.location == InputLocation.PATH and item.value == "marker123"
        for item in kept
    )


def test_path_reflected_only_in_script_is_still_a_candidate():
    features = _features(
        "https://lab.test/users/marker123",
        '<script>const selected = "marker123";</script>',
    )
    selection = CandidateSelector().select(features)
    kept = [features.inputs[item.input_index].input for item in selection.kept]

    assert any(
        item.location == InputLocation.PATH and item.value == "marker123"
        for item in kept
    )


def test_tied_scores_put_primary_inputs_first_then_preserve_original_order():
    features = InjectionFeatures(
        inputs=[
            _input_feature(
                InputLocation.COOKIE, "cookie", ReflectionContext.HTML_ATTRIBUTE
            ),
            _input_feature(InputLocation.QUERY, "a", ReflectionContext.HTML_TEXT),
            _input_feature(InputLocation.JSON, "a", ReflectionContext.HTML_TEXT),
            _input_feature(
                InputLocation.HEADER, "marker", ReflectionContext.HTML_ATTRIBUTE
            ),
        ],
        response=ResponseMetadata("text/html", 200, 100),
        warnings=[],
    )

    selection = CandidateSelector().select(features)

    assert [decision.score.total for decision in selection.kept] == [8, 8, 8, 8]
    assert [decision.input_index for decision in selection.kept] == [1, 2, 0, 3]


@pytest.mark.parametrize(
    ("context", "expected"),
    [
        (ReflectionContext.JAVASCRIPT, 4),
        (ReflectionContext.URL, 3),
        (ReflectionContext.UNKNOWN, 0),
    ],
)
def test_context_strength_has_fixed_weight(context, expected):
    features = InjectionFeatures(
        inputs=[_input_feature(InputLocation.QUERY, "marker", context)],
        response=ResponseMetadata("text/html", 200, 100),
        warnings=[],
    )

    decision = CandidateSelector().select(features).decisions[0]

    assert decision.score.context_score == expected


@pytest.mark.parametrize("threshold", [True, 1.5, "7", None, -1])
def test_thresholds_require_nonnegative_integers(threshold):
    with pytest.raises((TypeError, ValueError)):
        CandidateSelector(secondary_threshold=threshold)


def test_unknown_origin_requires_secondary_strength():
    features = InjectionFeatures(
        inputs=[
            _input_feature(
                InputLocation.UNKNOWN, "monkey", ReflectionContext.HTML_TEXT
            ),
            _input_feature(
                InputLocation.UNKNOWN,
                "infinite-monkey-7f91c2",
                ReflectionContext.HTML_ATTRIBUTE,
            ),
        ],
        response=ResponseMetadata("text/html", 200, 100),
        warnings=[],
    )

    selection = CandidateSelector().select(features)

    assert [decision.score.total for decision in selection.decisions] == [6, 9]
    assert [decision.input_index for decision in selection.kept] == [1]


def test_best_observed_context_is_used_once():
    feature = _input_feature(InputLocation.QUERY, "marker", ReflectionContext.HTML_TEXT)
    feature.reflection_locations.append(
        Reflection(50, 6, ReflectionContext.URL, "irrelevant")
    )
    features = InjectionFeatures(
        inputs=[feature],
        response=ResponseMetadata("text/html", 200, 100),
        warnings=[],
    )

    decision = CandidateSelector().select(features).decisions[0]

    assert decision.score.context_score == 3
    assert decision.score.concentration_score == 0


@pytest.mark.parametrize("body_length,offset", [(0, 0), (100, -1), (100, 100)])
def test_invalid_observed_offsets_do_not_receive_distribution_score(
    body_length, offset
):
    features = InjectionFeatures(
        inputs=[
            _input_feature(
                InputLocation.QUERY, "a", ReflectionContext.HTML_TEXT, offset
            )
        ],
        response=ResponseMetadata("text/html", 200, body_length),
        warnings=[],
    )

    decision = CandidateSelector().select(features).decisions[0]

    assert decision.score.concentration_score == 0
    assert decision.score.noise_penalty == 0


def test_two_nearby_complete_matches_receive_concentration_bonus():
    feature = _input_feature(InputLocation.QUERY, "marker", ReflectionContext.HTML_TEXT)
    feature.reflection_locations.append(
        Reflection(15, 6, ReflectionContext.HTML_TEXT, "irrelevant")
    )
    features = InjectionFeatures(
        inputs=[feature],
        response=ResponseMetadata("text/html", 200, 100),
        warnings=[],
    )

    decision = CandidateSelector().select(features).decisions[0]

    assert decision.score.concentration_score == 1


def test_unicode_response_uses_character_offsets_and_length_for_spread():
    body = ("é" * 10) + ("<p>marker</p>" + "é" * 50) * 3 + "<p>marker</p>" + "é" * 10
    features = _features("http://lab.local/?q=marker", body)

    decision = CandidateSelector().select(features).decisions[0]

    assert features.response.body_length == len(body)
    assert decision.score.noise_penalty == -3

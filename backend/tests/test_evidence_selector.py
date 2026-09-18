import pytest

from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.features.evidence_selector import EvidenceSelector
from app.features.injection_feature_extractor import InputFeature, Reflection
from app.features.reflection_context_classifier import ReflectionContext


def feature(body: str, value: str, name: str, offsets_and_contexts):
    reflections = [
        Reflection(
            offset,
            len(value),
            context,
            body[max(0, offset - 40) : offset + min(len(value), 120) + 40],
        )
        for offset, context in offsets_and_contexts
    ]
    return InputFeature(
        NormalizedInput(name, value, InputLocation.QUERY, 1), reflections
    )


def test_six_occurrences_keep_context_diversity_and_rank_search_heading_first():
    body = (
        "<h1>5 search results for 'a'</h1>"
        '<a href="/labheader">a</a>'
        "<p>Nokia Apps data cats a</p>"
    )
    locations = [
        (body.index("'a'") + 1, ReflectionContext.HTML_TEXT),
        (body.index("labheader") + 1, ReflectionContext.URL),
        (body.index("Nokia") + 4, ReflectionContext.HTML_TEXT),
        (body.index("cats") + 1, ReflectionContext.HTML_TEXT),
        (body.index("data") + 1, ReflectionContext.HTML_TEXT),
        (body.rindex(" a</p>") + 1, ReflectionContext.HTML_TEXT),
    ]

    result = EvidenceSelector().select(feature(body, "a", "search", locations), body)

    assert result.observed_count == 6
    assert result.selected_count == 5
    assert result.evidence_sampled is True
    assert result.selected[0].offset == locations[0][0]
    assert {item.context for item in result.selected} == {
        ReflectionContext.HTML_TEXT,
        ReflectionContext.URL,
    }


@pytest.mark.parametrize(
    ("count", "expected_selected", "sampled"),
    [(0, 0, False), (1, 1, False), (5, 5, False), (6, 5, True)],
)
def test_count_boundary_after_selection(count, expected_selected, sampled):
    body = " ".join("a" for _ in range(count))
    offsets = [(index * 2, ReflectionContext.HTML_TEXT) for index in range(count)]

    result = EvidenceSelector().select(feature(body, "a", "q", offsets), body)

    assert result.observed_count == count
    assert result.selected_count == expected_selected
    assert result.evidence_sampled is sampled


def test_exact_duplicate_is_collapsed_but_overlapping_offsets_remain_distinct():
    body = "aaa"
    locations = [
        (0, ReflectionContext.HTML_TEXT),
        (0, ReflectionContext.HTML_TEXT),
        (1, ReflectionContext.HTML_TEXT),
    ]

    result = EvidenceSelector().select(feature(body, "aa", "q", locations), body)

    assert result.observed_count == 2
    assert result.selected_count == 2
    assert result.evidence_sampled is False
    assert [item.offset for item in result.selected] == [0, 1]


def test_five_contexts_are_all_represented_before_any_extra_text_occurrence():
    body = "a a a a a a"
    contexts = [
        ReflectionContext.HTML_TEXT,
        ReflectionContext.HTML_TEXT,
        ReflectionContext.HTML_ATTRIBUTE,
        ReflectionContext.JAVASCRIPT,
        ReflectionContext.URL,
        ReflectionContext.UNKNOWN,
    ]
    locations = [(index * 2, context) for index, context in enumerate(contexts)]

    result = EvidenceSelector().select(feature(body, "a", "q", locations), body)

    assert result.observed_count == 6
    assert result.selected_count == 5
    assert set(item.context for item in result.selected) == set(contexts)
    assert [item.offset for item in result.selected] == [4, 6, 8, 0, 10]


def test_parameter_name_hint_checks_real_body_boundary_not_clipped_excerpt_edge():
    body = "x" * 10 + "search" + " " * 34 + "a" + " " * 100 + "search a"
    first = 50
    second = body.rindex("a")

    result = EvidenceSelector().select(
        feature(
            body,
            "a",
            "search",
            [
                (first, ReflectionContext.HTML_TEXT),
                (second, ReflectionContext.HTML_TEXT),
            ],
        ),
        body,
    )

    assert [item.offset for item in result.selected] == [second, first]


def test_parameter_name_equal_to_value_does_not_bonus_its_own_match():
    body = "<p>search</p>" + " " * 100 + "<p>search results for 'search'</p>"
    offsets = []
    cursor = 0
    while (offset := body.find("search", cursor)) >= 0:
        offsets.append((offset, ReflectionContext.HTML_TEXT))
        cursor = offset + 1

    result = EvidenceSelector().select(feature(body, "search", "search", offsets), body)

    assert len(offsets) == 3
    assert result.selected[-1].offset == offsets[0][0]


def test_excerpt_must_belong_to_the_claimed_response_offset():
    body = "<p>first monkey</p>" + " " * 100 + "<p>second monkey</p>"
    first_offset = body.index("monkey")
    second_offset = body.rindex("monkey")
    wrong_excerpt = body[max(0, second_offset - 40) : second_offset + 6 + 40]
    mismatched = InputFeature(
        NormalizedInput("q", "monkey", InputLocation.QUERY, 1),
        [Reflection(first_offset, 6, ReflectionContext.HTML_TEXT, wrong_excerpt)],
    )

    with pytest.raises(ValueError, match="excerpt"):
        EvidenceSelector().select(mismatched, body)

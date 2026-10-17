"""INPUT-01 semantic and candidate behavior through the public preview boundary."""

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from app.classification.input_semantics import InputSemanticClassifier
from app.classification.vulnerability_candidates import VulnerabilityCandidateEngine
from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.context import build_analysis_context_preview


def transaction(
    *,
    url="https://lab.test/",
    method="GET",
    request_headers=(),
    request_body=None,
    response_headers=(),
    response_body="",
):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": url,
                "header_entries": list(request_headers),
                "body": request_body,
            },
            "response": {
                "status_code": 200,
                "header_entries": list(response_headers),
                "body": response_body,
            },
        }
    )


def by_input(result, name, occurrence=1, location="QUERY"):
    return next(
        item
        for item in result.semantics
        if item.input.name == name
        and item.input.occurrence == occurrence
        and item.input.location == location
    )


def candidates_for(result, name, occurrence=1, location="QUERY"):
    return {
        item.vulnerability: item
        for item in result.candidates
        if item.input.name == name
        and item.input.occurrence == occurrence
        and item.input.location == location
    }


def test_search_input_is_multilabel_without_confirming_bug():
    context = build_analysis_context_preview(
        transaction(url="https://lab.test/search?q=monkey")
    )
    q = by_input(context.candidates, "q")
    assert {"USER_CONTROLLED", "SEARCH_LIKE"} <= set(q.tags)
    matches = candidates_for(context.candidates, "q")
    assert {key: item.priority for key, item in matches.items()} == {
        "XSS": "MEDIUM",
        "SQL_INJECTION": "MEDIUM",
    }
    assert context.observation["request"]["inputs"][1]["tags"] == ()
    assert not any(
        word in json.dumps(asdict(context.candidates)).lower()
        for word in ("vulnerable", "confirmed")
    )


def test_named_url_and_redirect_have_distinct_priorities():
    plain = build_analysis_context_preview(
        transaction(url="https://lab.test/go?url=https%3A%2F%2Fexample.com")
    ).candidates
    redirect = build_analysis_context_preview(
        transaction(url="https://lab.test/go?redirect_url=https%3A%2F%2Fexample.com")
    ).candidates
    assert candidates_for(plain, "url")["SSRF"].priority == "MEDIUM"
    tags = by_input(redirect, "redirect_url").tags
    assert {"URL_LIKE", "REDIRECT_LIKE", "USER_CONTROLLED"} <= set(tags)
    result = candidates_for(redirect, "redirect_url")
    assert result["SSRF"].priority == "MEDIUM"
    assert result["OPEN_REDIRECT"].priority == "HIGH"


def test_callback_merges_two_ssrf_rules_into_one_candidate():
    result = build_analysis_context_preview(
        transaction(url="https://lab.test/go?callback_url=https%3A%2F%2Fexample.com")
    ).candidates
    matches = candidates_for(result, "callback_url")
    assert matches["SSRF"].priority == "HIGH"
    assert matches["SSRF"].matched_rule_ids == (
        "ssrf.named_url",
        "ssrf.callback",
        "ssrf.value_url",
    )
    assert matches["OPEN_REDIRECT"].priority == "MEDIUM"
    assert sum(item.vulnerability == "SSRF" for item in result.candidates) == 1


def test_nested_json_command_retains_path_and_priority():
    result = build_analysis_context_preview(
        transaction(
            url="https://lab.test/api/jobs",
            method="POST",
            request_headers=({"name": "Content-Type", "value": "application/json"},),
            request_body='{"job":{"cmd":"status"}}',
        )
    ).candidates
    cmd = by_input(result, "cmd", location="JSON")
    assert cmd.input.path == '$["job"]["cmd"]'
    assert "COMMAND_LIKE" in cmd.tags
    assert (
        candidates_for(result, "cmd", location="JSON")["OS_COMMAND_INJECTION"].priority
        == "HIGH"
    )


def test_identifier_and_file_inputs_get_separate_candidates():
    result = build_analysis_context_preview(
        transaction(url="https://lab.test/user?id=123&file=report.pdf")
    ).candidates
    assert {"SQL_INJECTION", "IDOR"} <= set(candidates_for(result, "id"))
    assert candidates_for(result, "file")["PATH_TRAVERSAL"].priority == "MEDIUM"


def test_same_vulnerability_rules_merge_without_priority_inflation():
    result = build_analysis_context_preview(
        transaction(url="https://lab.test/download?filepath=report.pdf")
    ).candidates
    traversal = candidates_for(result, "filepath")["PATH_TRAVERSAL"]
    assert traversal.matched_rule_ids == ("path.file", "path.path")
    assert traversal.priority == "MEDIUM"
    assert (
        sum(item.vulnerability == "PATH_TRAVERSAL" for item in result.candidates) == 1
    )


def test_duplicate_query_parameters_keep_distinct_occurrences():
    result = build_analysis_context_preview(
        transaction(url="https://lab.test/user?id=1&id=2")
    ).candidates
    assert by_input(result, "id", 1).input != by_input(result, "id", 2).input
    assert (
        len([item for item in result.candidates if item.vulnerability == "IDOR"]) == 2
    )


def test_user_id_camel_snake_and_compact_match_without_fuzzy_color():
    result = build_analysis_context_preview(
        transaction(
            url="https://lab.test/?userId=1&user_id=2&userid=3"
            "&searchTerm=monkey&color=blue"
        )
    ).candidates
    for name in ("userId", "user_id", "userid"):
        assert "IDENTIFIER_LIKE" in by_input(result, name).tags
    assert by_input(result, "color").tags == ("USER_CONTROLLED",)
    assert "SEARCH_LIKE" in by_input(result, "searchTerm").tags
    assert not candidates_for(result, "color")


def test_secret_is_not_inspected_or_emitted_as_raw_value():
    secret = "sensitive-token-987"
    context = build_analysis_context_preview(
        transaction(
            url=f"https://lab.test/?access_token={secret}&q=monkey",
            response_body=f"<p>{secret}</p>",
            response_headers=({"name": "Content-Type", "value": "text/html"},),
        )
    )
    output = json.dumps(asdict(context))
    assert secret not in output
    token = by_input(context.candidates, "access_token")
    assert "TOKEN_LIKE" in token.tags
    assert not candidates_for(context.candidates, "access_token")


def test_value_format_is_supporting_not_high_priority_by_itself():
    result = build_analysis_context_preview(
        transaction(
            url="https://lab.test/?color=https%3A%2F%2Fexample.com&page=2&port=443"
        )
    ).candidates
    assert "URL_LIKE" in by_input(result, "color").tags
    assert candidates_for(result, "color")["SSRF"].priority == "LOW"
    assert "PAGE_LIKE" in by_input(result, "page").tags
    assert not candidates_for(result, "page")
    assert "PORT_LIKE" in by_input(result, "port").tags
    assert not candidates_for(result, "port")


def test_method_and_technology_do_not_create_candidates():
    base = transaction(url="https://lab.test/?color=blue")
    post = transaction(url="https://lab.test/?color=blue", method="POST")
    tech = transaction(
        url="https://lab.test/?color=blue",
        response_headers=({"name": "X-Powered-By", "value": "Express"},),
    )
    assert not build_analysis_context_preview(base).candidates.candidates
    assert not build_analysis_context_preview(post).candidates.candidates
    assert not build_analysis_context_preview(tech).candidates.candidates


def test_preview_bounds_semantics_candidates_and_reports_original_counts():
    query = "&".join(f"id={index}" for index in range(200))
    context = build_analysis_context_preview(
        transaction(url=f"https://lab.test/?{query}")
    )
    assert len(context.candidates.semantics) == 128
    assert len(context.candidates.candidates) == 256
    assert context.preview_lists["candidates.semantics"].original_count == 200
    assert context.preview_lists["candidates.candidates"].original_count == 400
    assert context.preview_lists["candidates.candidates"].truncated
    assert asdict(context) == asdict(
        build_analysis_context_preview(transaction(url=f"https://lab.test/?{query}"))
    )


def test_catalog_rejects_uncontrolled_candidate_rule(tmp_path):
    catalog = json.loads(
        Path("app/classification/vulnerability_candidate_rules.json").read_text(
            encoding="utf-8"
        )
    )
    catalog["rules"][0]["requires"]["tags_all"] = ["SEARCH_LIKE"]
    path = tmp_path / "bad_rules.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="USER_CONTROLLED"):
        VulnerabilityCandidateEngine(path)


def test_semantic_catalog_rejects_unknown_tag(tmp_path):
    catalog = json.loads(
        Path("app/classification/input_semantic_rules.json").read_text(encoding="utf-8")
    )
    catalog["name_rules"][0]["tag"] = "UNKNOWN_TAG"
    path = tmp_path / "bad_semantics.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="semantic rule"):
        InputSemanticClassifier(path)


@pytest.mark.parametrize(
    "name",
    ["input_search.json", "input_redirect.json", "input_nested_command.json"],
)
def test_preview_fixture_is_valid_and_contains_candidates(name):
    path = Path("tests/fixtures") / name
    tx = HttpTransaction.model_validate_json(path.read_text(encoding="utf-8"))
    observation = TargetObservationBuilder().build(tx)
    semantics = InputSemanticClassifier().classify(observation)
    result = VulnerabilityCandidateEngine().generate(observation, semantics)
    assert result.candidates
    preview = build_analysis_context_preview(tx)
    assert json.loads(json.dumps(asdict(preview)))["candidates"]["candidates"]

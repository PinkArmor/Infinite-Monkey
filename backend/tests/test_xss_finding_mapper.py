from copy import deepcopy
from pathlib import Path

import pytest

from app.domain.models.finding import Finding, Severity
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder
from app.services.xss_finding_mapper import XssFindingMapper


@pytest.fixture
def source() -> XssAnalysisInput:
    transaction = HttpTransaction.model_validate_json(
        (Path(__file__).parent / "fixtures/injection_transaction.json").read_text(
            encoding="utf-8"
        )
    )
    normalized = HttpNormalizer().normalize(transaction)
    features = InjectionFeatureExtractor().extract(normalized)
    return XssAnalysisInputBuilder().build(
        transaction, normalized, features, input_index=0
    )


def make_result(classification: str, **changes) -> XssAnalysisResult:
    payload = {
        "classification": classification,
        "xss_type": "reflected",
        "parameter": "q",
        "context": "HTML_ATTRIBUTE",
        "confidence": 0.81,
        "evidence": ['<input value="monkey">'],
        "explanation": "untrusted model explanation",
        "recommendation": "untrusted model recommendation",
    }
    payload.update(changes)
    return XssAnalysisResult.model_validate(payload)


@pytest.mark.parametrize(
    ("classification", "weakness", "cwe", "severity"),
    [
        (
            "reflected_xss_candidate",
            "Potential Reflected XSS",
            "CWE-79",
            Severity.MEDIUM,
        ),
        (
            "harmless_reflection",
            "Reflected Input Assessed as Harmless (Unverified)",
            None,
            Severity.INFO,
        ),
        (
            "insufficient_evidence",
            "Reflected XSS Analysis Inconclusive",
            None,
            Severity.INFO,
        ),
        (
            "no_xss",
            "No Reflected XSS Evidence Observed",
            None,
            Severity.INFO,
        ),
    ],
)
def test_maps_each_classification_to_public_contract(
    source, classification, weakness, cwe, severity
):
    changes = {}
    if classification == "no_xss":
        changes = {"xss_type": None, "context": None, "evidence": []}
        data = source.model_dump(mode="json")
        data["reflection"] = {"found": False, "locations": [], "truncated": False}
        source = XssAnalysisInput.model_validate(data)

    finding = XssFindingMapper().map(make_result(classification, **changes), source)

    assert isinstance(finding, Finding)
    assert finding.weakness == weakness
    assert finding.cwe == cwe
    assert finding.severity is severity
    assert finding.confidence == 0.81


def test_candidate_uses_cwe_79_and_does_not_claim_confirmed_execution(source):
    finding = XssFindingMapper().map(make_result("reflected_xss_candidate"), source)

    assert finding.cwe == "CWE-79"
    assert "potential" in finding.explanation.lower()
    assert "does not confirm browser execution" in finding.explanation.lower()


def test_evidence_is_rebuilt_from_all_selected_reflections(source):
    source_data = source.model_dump(mode="json")
    second = deepcopy(source_data["reflection"]["locations"][0])
    second.update(offset=30, context="HTML_TEXT", excerpt="second grounded excerpt")
    source_data["reflection"]["locations"].append(second)
    source_data["reflection"]["observed_count"] = 2
    multi_source = XssAnalysisInput.model_validate(source_data)

    finding = XssFindingMapper().map(
        make_result("insufficient_evidence", evidence=[]), multi_source
    )

    assert len(finding.evidence) == 2
    assert all(item.location == "response.body" for item in finding.evidence)
    assert "query:'q' occurrence=1, path=None" in finding.evidence[0].description
    assert "context=HTML_ATTRIBUTE, character=14, length=6" in (
        finding.evidence[0].description
    )
    assert '<input value="monkey">' in finding.evidence[0].description
    assert "context=HTML_TEXT, character=30" in finding.evidence[1].description
    assert "second grounded excerpt" in finding.evidence[1].description


def test_no_reflection_keeps_deterministic_selected_input_evidence(source):
    data = source.model_dump(mode="json")
    data["reflection"] = {"found": False, "locations": [], "truncated": False}
    no_reflection = XssAnalysisInput.model_validate(data)
    result = make_result(
        "no_xss", xss_type=None, context=None, evidence=[], parameter="q"
    )

    finding = XssFindingMapper().map(result, no_reflection)

    assert finding.evidence[0].location == "request.query"
    assert "query:'q' occurrence=1, path=None" in finding.evidence[0].description
    assert "no literal response reflection was supplied" in (
        finding.evidence[0].description
    )
    assert "monkey" not in finding.evidence[0].description


def test_untrusted_model_text_never_enters_finding_fields(source):
    marker = "MODEL_RAW_SECRET_DO_NOT_COPY"
    result = make_result(
        "insufficient_evidence",
        evidence=[marker],
        explanation=marker,
        recommendation=marker,
    )

    finding = XssFindingMapper().map(result, source)

    assert marker not in finding.model_dump_json()


def test_javascript_evidence_keeps_the_sink_and_the_markup_after_it():
    page = (
        "<h1>0 search results for 'mckesson'</h1>\n"
        "<script>\n"
        "var searchTerms = 'mckesson';\n"
        "document.write('<img src=\"/resources/images/tracker.gif"
        "?searchTerms='+encodeURIComponent(searchTerms)+'\">');\n"
        "</script>\n"
        '<section class="blog-list">\n'
        '<a href="/">Back to Blog</a>\n'
        "</section>"
    )
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/?search=mckesson",
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": page,
            },
        }
    )
    normalized = HttpNormalizer().normalize(transaction)
    features = InjectionFeatureExtractor().extract(normalized)
    index = next(
        item
        for item, feature in enumerate(features.inputs)
        if feature.input.name == "search"
    )
    source = XssAnalysisInputBuilder().build(
        transaction, normalized, features, input_index=index
    )
    finding = XssFindingMapper().map(
        make_result(
            "insufficient_evidence",
            evidence=[],
            parameter="search",
            context="JAVASCRIPT",
        ),
        source,
        page,
    )
    javascript = next(
        item.description
        for item in finding.evidence
        if "context=JAVASCRIPT" in item.description
    )

    assert "Sink: document.write" in javascript
    assert "encodeURIComponent(searchTerms)" in javascript
    assert "Back to Blog" in javascript
    assert "document.writ<" not in javascript


@pytest.mark.parametrize("invalid", [None, "raw model text", {}, 1])
def test_rejects_non_result_inputs(source, invalid):
    with pytest.raises(TypeError, match="XssAnalysisResult"):
        XssFindingMapper().map(invalid, source)


@pytest.mark.parametrize("invalid", [None, "source", {}, 1])
def test_rejects_non_source_inputs(invalid):
    with pytest.raises(TypeError, match="XssAnalysisInput"):
        XssFindingMapper().map(make_result("insufficient_evidence"), invalid)

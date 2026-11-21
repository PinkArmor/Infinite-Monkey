"""LLM-01 packet, grounding, model-call coverage, and passive policy gates."""

import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.classification.input_semantics import InputSemanticClassifier
from app.classification.models import (
    VulnerabilityCandidate,
    VulnerabilityCandidateResult,
)
from app.classification.vulnerability_candidates import VulnerabilityCandidateEngine
from app.correlation.models import InputResponseCorrelationResult
from app.correlation.reflection import InputResponseCorrelator
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_context_analyzer import LLMContextAnalyzer
from app.infrastructure.llm.ollama_client import OllamaTimeoutError
from app.main import create_app
from app.observation.builder import TargetObservationBuilder
from app.parsers.xss_context_output_parser import XssContextOutputParser
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssOutputJsonError,
    XssOutputSchemaError,
)
from app.prompts.xss_context_prompt_builder import XssContextPromptBuilder
from app.services.xss_context_finding_mapper import XssContextFindingMapper
from app.services.xss_context_input_builder import XssContextInputBuilder


def transaction(
    url="https://lab.test/?q=monkey",
    body="<p>monkey</p>",
    *,
    content_type="text/html",
    nosniff=False,
):
    headers = [{"name": "Content-Type", "value": content_type}]
    if nosniff:
        headers.append({"name": "X-Content-Type-Options", "value": "nosniff"})
    return HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": url},
            "response": {"status_code": 200, "header_entries": headers, "body": body},
        }
    )


def packet(tx):
    observation = TargetObservationBuilder().build(tx)
    semantics = InputSemanticClassifier().classify(observation)
    correlations = InputResponseCorrelator().correlate(observation)
    candidates = VulnerabilityCandidateEngine().generate(
        observation, semantics, correlations
    )
    candidate = next(c for c in candidates.candidates if c.vulnerability == "XSS")
    semantic = next(s for s in semantics.semantics if s.input == candidate.input)
    correlation = next(
        c for c in correlations.correlations if c.input == candidate.input
    )
    return XssContextInputBuilder().build(observation, semantic, candidate, correlation)


def output(assessment="insufficient_evidence", evidence_ids=None, limitations=None):
    return json.dumps(
        {
            "assessment": assessment,
            "evidence_ids": evidence_ids or [],
            "reasoning_summary": "Only a benign reflected marker is observed.",
            "next_test_hypothesis": "Review contextual escaping in an authorized test.",
            "limitations": limitations or [],
        }
    )


def test_packet_is_candidate_scoped_with_deterministic_evidence_ids():
    selected = packet(transaction(body='<p>monkey</p><input value="monkey">'))
    assert [item.id for item in selected.occurrences] == ["r1", "r2"]
    assert [item.context for item in selected.occurrences] == [
        "HTML_TEXT",
        "HTML_ATTRIBUTE",
    ]
    assert selected.sampling.observed_in_scanned_regions == 2
    prompt = XssContextPromptBuilder().build(selected)
    assert "SQL_INJECTION" not in prompt
    assert "TechnologyFingerprint" not in prompt
    assert '"candidate_priority": "HIGH"' in prompt


def test_prompt_treats_identity_and_cited_syntax_as_authoritative():
    prompt = XssContextPromptBuilder().build(packet(transaction()))
    assert "selected input identity" in prompt.lower()
    assert "Never rename it or invent another parameter" in prompt
    assert "when they actually appear in the target value or cited evidence" in prompt
    assert 'value "a", WEAK, HTML_TEXT: insufficient_evidence' in prompt
    assert 'PATH value "xss_r" repeated only in href/navigation' in prompt
    assert 'value "<abc>" observed only as "&lt;abc&gt;"' in prompt
    assert 'starting with "Test whether", "Check whether", or "Probe whether"' in prompt


def test_finding_identity_comes_from_packet_and_model_prose_is_not_displayed():
    selected = packet(transaction(body='<input value="monkey">'))
    raw = json.loads(output("reflected_xss_candidate", ["r1"]))
    raw["reasoning_summary"] = "The location parameter may need review."
    raw["next_test_hypothesis"] = "Test whether MODEL_PROSE_SENTINEL executes."
    result = XssContextOutputParser().parse(json.dumps(raw), selected)
    finding = XssContextFindingMapper().map(result, selected)
    assert "input QUERY:'q'" in finding.evidence[0].description
    assert "location parameter" not in finding.evidence[0].description
    assert "location parameter" not in finding.explanation
    assert "MODEL_PROSE_SENTINEL" not in finding.recommendation
    assert "HTML_ATTRIBUTE" in finding.explanation
    assert "Evidence r1" in finding.explanation


def test_packet_does_not_include_known_secret_from_other_input():
    tx = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/?q=monkey&access_token=SECRET123",
            },
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                "body": "<p>monkey</p><p>SECRET123</p>",
            },
        }
    )
    prompt = XssContextPromptBuilder().build(packet(tx))
    assert "SECRET123" not in prompt
    assert "access_token" not in prompt


def test_llm_selection_keeps_late_javascript_with_eight_slot_cap():
    body = "<p>monkey</p>" * 40 + '<script>const q="monkey";</script>'
    selected = packet(transaction(body=body))
    assert selected.sampling.observed_in_scanned_regions == 41
    assert selected.sampling.retained_by_correlator == 32
    assert selected.sampling.emitted_to_llm == 8
    assert selected.sampling.correlation_sampled
    assert selected.sampling.llm_sampled
    assert any(hit.context == "JAVASCRIPT" for hit in selected.occurrences)
    assert [hit.id for hit in selected.occurrences] == [f"r{i}" for i in range(1, 9)]


def test_ambiguous_and_unknown_only_require_insufficient():
    ambiguous = packet(
        transaction(
            url="https://lab.test/?q=monkey&search=monkey", body="<p>monkey</p>"
        )
    )
    assert ambiguous.forced_insufficient
    with pytest.raises(XssOutputGroundingError):
        XssContextOutputParser().parse(
            output("reflected_xss_candidate", ["r1"], ["AMBIGUOUS_SHARED_VALUE"]),
            ambiguous,
        )
    unknown = packet(transaction(body="<!-- monkey -->"))
    assert unknown.forced_insufficient


def test_partial_scan_keeps_usable_head_evidence_and_limitation():
    selected = packet(transaction(body='<input value="monkey">' + "x" * 400_000))
    assert selected.body_scan_status == "PARTIAL"
    assert not selected.forced_insufficient
    assert selected.limitations == ("PARTIAL_BODY_SCAN",)
    result = XssContextOutputParser().parse(
        output("reflected_xss_candidate", ["r1"], ["PARTIAL_BODY_SCAN"]),
        selected,
    )
    assert result.assessment == "reflected_xss_candidate"
    with pytest.raises(XssOutputGroundingError):
        XssContextOutputParser().parse(
            output("reflected_xss_candidate", ["r1"]), selected
        )


def test_harmless_gate_accepts_complete_json_and_nosniff_plain_text_only():
    json_packet = packet(
        transaction(body='{"query":"monkey"}', content_type="application/json")
    )
    assert json_packet.harmless_eligible
    plain_packet = packet(
        transaction(body="monkey", content_type="text/plain", nosniff=True)
    )
    assert plain_packet.harmless_eligible
    assert not packet(
        transaction(body="monkey", content_type="text/plain")
    ).harmless_eligible
    assert not packet(transaction(body="<p>monkey</p>")).harmless_eligible
    assert (
        XssContextOutputParser()
        .parse(output("harmless_reflection", ["r1"]), json_packet)
        .assessment
        == "harmless_reflection"
    )


def test_parser_distinguishes_model_errors_from_insufficient_assessment():
    selected = packet(transaction())
    parser = XssContextOutputParser()
    assert parser.parse(output(), selected).assessment == "insufficient_evidence"
    with pytest.raises(XssOutputJsonError):
        parser.parse("{broken", selected)
    with pytest.raises(XssOutputSchemaError):
        parser.parse(output("definitely_vulnerable"), selected)
    with pytest.raises(XssOutputGroundingError):
        parser.parse(output("reflected_xss_candidate", ["r99"]), selected)
    with pytest.raises(XssOutputGroundingError):
        parser.parse(output("harmless_reflection", ["r1"]), selected)
    with pytest.raises(XssOutputGroundingError):
        parser.parse(output("reflected_xss_candidate"), selected)
    forged = json.loads(output())
    forged["parameter"] = "other"
    with pytest.raises(XssOutputSchemaError):
        parser.parse(json.dumps(forged), selected)
    certainty = json.loads(output())
    certainty["reasoning_summary"] = "This endpoint is safe from XSS."
    with pytest.raises(XssOutputGroundingError):
        parser.parse(json.dumps(certainty), selected)
    forged.pop("parameter")
    forged["context"] = "JAVASCRIPT"
    with pytest.raises(XssOutputSchemaError):
        parser.parse(json.dumps(forged), selected)


class FakeClient:
    def __init__(self):
        self.prompts = []

    def generate(self, prompt):
        self.prompts.append(prompt)
        return output()


class FixedClient:
    def __init__(self, raw=None, error=None):
        self.raw = raw
        self.error = error

    def generate(self, prompt):
        if self.error is not None:
            raise self.error
        return self.raw


class CapturingConstrainedClient(ConstrainedLLMClient):
    def __init__(self):
        self.schemas = []

    def generate(self, prompt):
        raise AssertionError("Constrained path must be used")

    def generate_with_schema(self, prompt, schema):
        self.schemas.append(schema)
        marker = '"limitations": ["PARTIAL_BODY_SCAN"]'
        limitations = ["PARTIAL_BODY_SCAN"] if marker in prompt else []
        return output(limitations=limitations)


@pytest.mark.parametrize(
    ("url", "body"),
    [
        ("https://lab.test/?search=a", "<h1>a</h1>"),
        ("https://lab.test/?id=1", "<p>1</p>"),
        ("https://lab.test/?flag=on", "<p>on</p>"),
        ("https://lab.test/?active=true", "<p>true</p>"),
    ],
)
def test_weak_only_reflection_does_not_call_model(url, body):
    tx = transaction(url=url, body=body)
    observation = TargetObservationBuilder().build(tx)
    correlations = InputResponseCorrelator().correlate(observation)
    assert any(item.occurrences for item in correlations.correlations)
    assert all(
        occurrence.significance == "WEAK"
        for item in correlations.correlations
        for occurrence in item.occurrences
    )
    fake = FakeClient()
    result = LLMContextAnalyzer(fake).analyze_with_scope(tx)
    assert fake.prompts == []
    assert result.findings == []
    assert result.analysis_scope.eligible_candidates == 0


def test_meaningful_search_marker_still_reaches_model():
    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(url="https://lab.test/?search=monkey", body="<h1>monkey</h1>")
    )
    assert outcome.analysis_scope.eligible_candidates == 1
    assert len(fake.prompts) == 1


def test_weak_repeated_search_reflection_returns_passive_info_without_model_call():
    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(
            url="https://lab.test/?search=rrrrr",
            body="<h1>5 search results for 'rrrrr'</h1>",
        )
    )

    assert fake.prompts == []
    assert outcome.analysis_scope.eligible_candidates == 0
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding.weakness == "Reflected Input Observed (Passive XSS Review)"
    assert finding.severity == "info"
    assert finding.confidence == 0.35
    assert "input QUERY:'search'" in finding.evidence[0].description
    assert "significance=WEAK" in finding.evidence[0].description
    assert "Qwen was not called" in finding.explanation


def test_javascript_reflection_prints_the_enclosing_script():
    body = """
    <section class=blog-header>
        <h1>0 search results for 'hhhhh'</h1>
    </section>
    <script>
        var searchTerms = 'hhhhh';
        document.write('<img src="/resources/images/tracker.gif?searchTerms='+encodeURIComponent(searchTerms)+'">');
    </script>
    """
    outcome = LLMContextAnalyzer(FakeClient()).analyze_with_scope(
        transaction(url="https://lab.test/?search=hhhhh", body=body)
    )
    finding = outcome.findings[0]
    script_evidence = next(
        item.description
        for item in finding.evidence
        if "context=JAVASCRIPT" in item.description
    )
    assert "<script>" in script_evidence
    assert "var searchTerms = 'hhhhh';" in script_evidence
    assert "document.write" in script_evidence
    assert "tracker.gif" in script_evidence


def test_dvwa_shape_sends_query_name_not_navigation_paths():
    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(
            url="https://lab.test/dvwa/vulnerabilities/xss_r/?name=monkey",
            body=(
                "<li onclick=\"window.location='../../vulnerabilities/xss_r/'\">"
                'XSS reflected</li><input value="monkey">'
            ),
        )
    )
    assert outcome.analysis_scope.eligible_candidates == 1
    assert len(fake.prompts) == 1
    packet_json = (
        fake.prompts[0]
        .split("BEGIN_UNTRUSTED_XSS_PACKET_JSON\n")[1]
        .split("\nEND_UNTRUSTED_XSS_PACKET_JSON")[0]
    )
    selected_input = json.loads(packet_json)["input"]
    assert (selected_input["location"], selected_input["name"]) == ("QUERY", "name")


def test_dvwa_high_encoded_payload_reaches_bounded_inconclusive_review():
    tx = transaction(
        url=(
            "https://lab.test/dvwa/vulnerabilities/xss_r/"
            "?name=%3Csvg%2Fonload%3Dalert%281%29%3E"
        ),
        body="<pre>Hello &lt;svg/onload=alert(1)&gt;</pre>",
    )
    observation = TargetObservationBuilder().build(tx)
    correlation = next(
        item
        for item in InputResponseCorrelator().correlate(observation).correlations
        if item.input.location == "QUERY" and item.input.name == "name"
    )
    assert [(item.match_type, item.context) for item in correlation.occurrences] == [
        ("HTML_ENCODED", "HTML_TEXT")
    ]

    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake).analyze_with_scope(tx)
    assert outcome.analysis_scope.eligible_candidates == 1
    assert len(outcome.findings) == 1
    assert outcome.findings[0].severity == "info"
    assert len(outcome.findings[0].evidence) == 1
    assert "match=HTML_ENCODED" in outcome.findings[0].evidence[0].description
    assert len(fake.prompts) == 1
    assert "CASE POLICY — ENCODED-ONLY REFLECTION" in fake.prompts[0]
    assert "Do not claim a bypass exists" in fake.prompts[0]
    with TestClient(create_app(LLMContextAnalyzer(fake))) as client:
        response = client.post("/api/v1/analyze", json=tx.model_dump(mode="json"))
    assert response.status_code == 200
    assert len(response.json()["findings"]) == 1
    assert len(fake.prompts) == 2


def test_single_short_abc_reflection_reaches_inconclusive_review():
    tx = transaction(
        url="https://lab.test/dvwa/vulnerabilities/xss_r/?name=abc",
        body="<pre>Hello abc</pre>",
    )
    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake).analyze_with_scope(tx)
    assert outcome.analysis_scope.eligible_candidates == 1
    assert len(outcome.findings) == 1
    assert outcome.findings[0].severity == "info"
    assert len(fake.prompts) == 1
    assert "CASE POLICY — SHORT WEAK MATCH" in fake.prompts[0]
    assert "Selected value length: 3 characters" in fake.prompts[0]
    assert "a one-character match" not in fake.prompts[0]
    packet_json = (
        fake.prompts[0]
        .split("BEGIN_UNTRUSTED_XSS_PACKET_JSON\n")[1]
        .split("\nEND_UNTRUSTED_XSS_PACKET_JSON")[0]
    )
    selected_input = json.loads(packet_json)["input"]
    assert (selected_input["location"], selected_input["name"]) == ("QUERY", "name")


@pytest.mark.parametrize(
    ("url", "body"),
    [
        (
            "https://lab.test/dvwa/vulnerabilities/xss_r/?name=abc",
            "<pre>Hello abc and abc</pre>",
        ),
        (
            "https://lab.test/dvwa/vulnerabilities/xss_r/?name=a",
            "<pre>Hello a</pre>",
        ),
    ],
)
def test_noisy_short_matches_still_skip_model(url, body):
    fake = FakeClient()
    result = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(url=url, body=body)
    )
    assert result.analysis_scope.eligible_candidates == 0
    assert fake.prompts == []


def test_review_only_packets_reject_positive_or_harmless_assessments():
    encoded = packet(
        transaction(
            url="https://lab.test/?name=%3Cabc%3E",
            body="<pre>Hello &lt;abc&gt;</pre>",
        )
    )
    weak = packet(
        transaction(url="https://lab.test/?name=abc", body="<pre>Hello abc</pre>")
    )
    parser = XssContextOutputParser()
    for selected in (encoded, weak):
        assert selected.forced_insufficient
        for assessment in ("reflected_xss_candidate", "harmless_reflection"):
            with pytest.raises(XssOutputGroundingError):
                parser.parse(output(assessment, ["r1"]), selected)
    encoded_raw = json.loads(output())
    encoded_raw["next_test_hypothesis"] = "Test whether CSS injection bypasses it."
    encoded_result = parser.parse(json.dumps(encoded_raw), encoded)
    encoded_finding = XssContextFindingMapper().map(encoded_result, encoded)
    assert "encoded or transformed representation" in encoded_finding.recommendation
    assert "CSS" not in encoded_finding.recommendation
    assert len(encoded_finding.evidence) == 1
    raw = json.loads(output())
    raw["next_test_hypothesis"] = "Test whether a script tag executes."
    weak_result = parser.parse(json.dumps(raw), weak)
    weak_finding = XssContextFindingMapper().map(weak_result, weak)
    assert "distinctive benign marker" in weak_finding.recommendation
    assert "script tag" not in weak_finding.recommendation
    assert len(weak_finding.evidence) == 1


@pytest.mark.parametrize(
    ("case_id", "url", "body", "assessment", "bad_prose", "required", "forbidden"),
    [
        (
            "C1",
            "https://lab.test/?name=ahhihih",
            "<pre>Hello ahhihih</pre>",
            "reflected_xss_candidate",
            "HTML_ATTRIBUTE script tag exists",
            "HTML_TEXT",
            ("HTML_ATTRIBUTE", "script tag"),
        ),
        (
            "C4",
            "https://lab.test/?name=pinkmarker",
            '<p>pinkmarker</p><input value="pinkmarker">'
            '<script>const q="pinkmarker";</script>',
            "reflected_xss_candidate",
            "pinkmarker contains an event handler and angle brackets",
            "JAVASCRIPT",
            ("event handler", "angle brackets", "script tag"),
        ),
        (
            "E1",
            "https://lab.test/dvwa/vulnerabilities/xss_r/?name=ahhihih",
            '<a href="/dvwa/vulnerabilities/xss_r/">xss_r</a>'
            "<div onclick=\"window.location='/dvwa/vulnerabilities/xss_r/'\"></div>"
            "<pre>Hello ahhihih</pre>",
            "reflected_xss_candidate",
            "The pre tag is an HTML attribute in onclick navigation",
            "HTML_TEXT",
            ("onclick", "HTML_ATTRIBUTE", "pre tag"),
        ),
        (
            "G2",
            "https://lab.test/?name=marker%3C",
            "<p>marker&lt;</p>",
            "insufficient_evidence",
            "The response contains &lt;marker&gt;",
            "HTML_ENCODED",
            ("&gt;", "marker<>", "encoding failure"),
        ),
        (
            "F3",
            "https://lab.test/?search=pinkmarker",
            "<!-- pinkmarker -->",
            "insufficient_evidence",
            "There is no mechanism for execution",
            "does not establish its output context",
            ("no mechanism", "safe"),
        ),
    ],
)
def test_eval_01a_display_ignores_hallucinated_prose(
    case_id, url, body, assessment, bad_prose, required, forbidden
):
    selected = packet(transaction(url=url, body=body))
    ids = [item.id for item in selected.occurrences]
    cited_ids = ids if assessment != "insufficient_evidence" else []
    raw = json.loads(output(assessment, cited_ids))
    raw["reasoning_summary"] = bad_prose
    raw["next_test_hypothesis"] = "Test whether " + bad_prose
    raw["limitations"] = list(selected.limitations)
    result = XssContextOutputParser().parse(json.dumps(raw), selected)
    finding = XssContextFindingMapper().map(result, selected)
    displayed = finding.explanation + " " + finding.recommendation
    assert required in displayed, case_id
    assert bad_prose not in displayed, case_id
    assert all(term.lower() not in displayed.lower() for term in forbidden), case_id
    assert finding.evidence, case_id


def test_mixed_weak_and_meaningful_occurrences_remain_eligible(monkeypatch):
    tx = transaction(body='<input value="monkey">')
    original = InputResponseCorrelator().correlate(TargetObservationBuilder().build(tx))
    item = original.correlations[0]
    assert len(item.occurrences) == 1
    mixed = InputResponseCorrelationResult(
        (
            replace(
                item,
                occurrences=(
                    replace(item.occurrences[0], significance="WEAK"),
                    item.occurrences[0],
                ),
            ),
        )
    )
    monkeypatch.setattr(
        InputResponseCorrelator, "correlate", lambda self, observation: mixed
    )
    fake = FakeClient()
    result = LLMContextAnalyzer(fake).analyze_with_scope(tx)
    assert len(fake.prompts) == 1
    assert result.analysis_scope.eligible_candidates == 1


def test_query_high_wins_one_call_budget_over_three_high_path_candidates(monkeypatch):
    tx = transaction(
        url="https://lab.test/alpha/bravo/charlie?name=monkey",
        body=('<input a="alpha" b="bravo" c="charlie" value="monkey">'),
    )

    def four_high_candidates(self, observation, semantics, correlations):
        refs = [
            item.input
            for item in semantics.semantics
            if item.input.location == "PATH"
            or (item.input.location == "QUERY" and item.input.name == "name")
        ]
        assert len(refs) == 4
        return VulnerabilityCandidateResult(
            semantics.semantics,
            tuple(VulnerabilityCandidate(ref, "XSS", "HIGH", (), ()) for ref in refs),
        )

    monkeypatch.setattr(VulnerabilityCandidateEngine, "generate", four_high_candidates)
    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake, max_calls=1).analyze_with_scope(tx)
    assert outcome.analysis_scope.eligible_candidates == 4
    assert outcome.analysis_scope.omitted_candidates == 3
    assert len(fake.prompts) == 1
    packet_json = (
        fake.prompts[0]
        .split("BEGIN_UNTRUSTED_XSS_PACKET_JSON\n")[1]
        .split("\nEND_UNTRUSTED_XSS_PACKET_JSON")[0]
    )
    selected_input = json.loads(packet_json)["input"]
    assert (selected_input["location"], selected_input["name"]) == ("QUERY", "name")


def test_exact_candidate_precedes_encoded_review_when_call_budget_is_one():
    tx = transaction(
        url="https://lab.test/?q=%3Cabc%3E&z=monkey",
        body="<p>&lt;abc&gt; monkey</p>",
    )
    fake = FakeClient()
    outcome = LLMContextAnalyzer(fake, max_calls=1).analyze_with_scope(tx)
    assert outcome.analysis_scope.eligible_candidates == 2
    assert outcome.analysis_scope.omitted_candidates == 1
    packet_json = (
        fake.prompts[0]
        .split("BEGIN_UNTRUSTED_XSS_PACKET_JSON\n")[1]
        .split("\nEND_UNTRUSTED_XSS_PACKET_JSON")[0]
    )
    assert json.loads(packet_json)["input"]["name"] == "z"


def test_analyzer_budget_is_partial_success_with_explicit_scope():
    tx = transaction(
        url="https://lab.test/?q=monkey&q=banana&q=cherry&q=purple",
        body=(
            '<input value="monkey"><input value="banana">'
            '<input value="cherry"><input value="purple">'
        ),
    )
    fake = FakeClient()
    result = LLMContextAnalyzer(fake, max_calls=3).analyze_with_scope(tx)
    assert len(fake.prompts) == 3
    assert len(result.findings) == 3
    assert result.analysis_scope.eligible_candidates == 4
    assert result.analysis_scope.analyzed_candidates == 3
    assert result.analysis_scope.omitted_candidates == 1
    assert result.analysis_scope.truncated
    assert result.analysis_scope.reason == "MODEL_CALL_BUDGET"


DOM_SEARCH = """
<html><body>
<form action="/" method="GET"><input type="text" name="search"></form>
<script>
function trackSearch(query) {
    document.write('<img src="/resources/images/tracker.gif?searchTerms=' + query + '">');
}
var query = (new URLSearchParams(window.location.search)).get('search');
if (query) { trackSearch(query); }
</script>
</body></html>
"""


def test_dom_search_source_is_reported_when_the_body_omits_the_value():
    fake = FakeClient()
    result = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(url="https://lab.test/?search=Attendance", body=DOM_SEARCH)
    )
    assert fake.prompts == []
    assert result.analysis_scope.eligible_candidates == 0
    assert [item.weakness for item in result.findings] == ["DOM Sink search"]
    assert "document.write" in result.findings[0].evidence[0].description
    assert ".get('search')" in result.findings[0].evidence[0].description


def test_store_id_script_is_reported_when_the_request_has_only_an_identifier():
    fake = FakeClient()
    page = """
    <html><body>
    <script>
    var store = (new URLSearchParams(window.location.search)).get('storeId');
    document.write('<option>' + store + '</option>');
    </script>
    </body></html>
    """
    result = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(url="https://lab.test/product?productId=1", body=page)
    )
    assert fake.prompts == []
    assert result.analysis_scope.eligible_candidates == 0
    assert [item.weakness for item in result.findings] == [
        "Hidden DOM Parameter storeId"
    ]
    evidence = result.findings[0].evidence[0].description
    assert "storeId is not in the request" in evidence
    assert ".get('storeId')" in evidence
    assert "document.write" in evidence


def test_return_path_script_is_reported_even_though_the_name_is_not_a_catalog_rule():
    fake = FakeClient()
    page = """
    <html><body>
    <a id="backLink" href="/">Back</a>
    <script>
    $('#backLink').attr("href", (new URLSearchParams(window.location.search)).get('returnPath'));
    </script>
    </body></html>
    """
    result = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(url="https://lab.test/feedback?returnPath=/", body=page)
    )
    assert fake.prompts == []
    assert [item.weakness for item in result.findings] == [
        "Hidden DOM Parameter returnPath"
    ]
    assert "returnPath" in result.findings[0].evidence[0].description
    assert ".get('returnPath')" in result.findings[0].evidence[0].description


def test_identifier_page_names_the_response_form_field():
    fake = FakeClient()
    result = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(
            url="https://lab.test/post?postId=10",
            body=(
                "<form action='/post/comment' method='POST'>"
                "<input type='hidden' name='csrf' value='tok'>"
                "<textarea name='comment'></textarea>"
                "</form>"
            ),
        )
    )
    assert fake.prompts == []
    assert result.analysis_scope.eligible_candidates == 0
    assert [item.weakness for item in result.findings] == [
        "Response Form Input May Reflect"
    ]
    assert "comment" in result.findings[0].explanation
    assert "<textarea name='comment'>" in result.findings[0].explanation
    assert "<textarea name='comment'>" in result.findings[0].evidence[0].description


def test_analyzer_no_reflection_makes_no_model_call():
    fake = FakeClient()
    result = LLMContextAnalyzer(fake).analyze_with_scope(
        transaction(body="<p>No result</p>")
    )
    assert result.findings == []
    assert fake.prompts == []
    assert result.analysis_scope.eligible_candidates == 0


def test_constrained_client_receives_packet_specific_limitations_schema():
    client = CapturingConstrainedClient()
    tx = transaction(body='<input value="monkey">' + "x" * 400_000)
    result = LLMContextAnalyzer(client).analyze_with_scope(tx)
    assert len(result.findings) == 1
    assert client.schemas[0]["properties"]["limitations"]["const"] == [
        "PARTIAL_BODY_SCAN"
    ]


def test_api_exposes_partial_scope_without_changing_finding_contract():
    tx = transaction(
        url="https://lab.test/?q=monkey&q=banana&q=cherry&q=purple",
        body=(
            '<input value="monkey"><input value="banana">'
            '<input value="cherry"><input value="purple">'
        ),
    )
    analyzer = LLMContextAnalyzer(FakeClient(), max_calls=3)
    with TestClient(create_app(analyzer)) as client:
        response = client.post("/api/v1/analyze", json=tx.model_dump(mode="json"))
    assert response.status_code == 200
    payload = response.json()
    assert payload["analysis_scope"] == {
        "eligible_candidates": 4,
        "analyzed_candidates": 3,
        "omitted_candidates": 1,
        "truncated": True,
        "reason": "MODEL_CALL_BUDGET",
    }
    assert len(payload["findings"]) == 3


@pytest.mark.parametrize(
    ("client", "expected_code"),
    [
        (FixedClient("{broken"), "OUTPUT_JSON_INVALID"),
        (FixedClient(output("definitely_vulnerable")), "OUTPUT_SCHEMA_INVALID"),
        (
            FixedClient(output("reflected_xss_candidate", ["r99"])),
            "OUTPUT_GROUNDING_FAILED",
        ),
        (FixedClient(error=OllamaTimeoutError("secret model detail")), "MODEL_TIMEOUT"),
    ],
)
def test_api_exposes_safe_failure_codes_not_fake_insufficient(client, expected_code):
    with TestClient(create_app(LLMContextAnalyzer(client))) as api:
        response = api.post(
            "/api/v1/analyze", json=transaction().model_dump(mode="json")
        )
    assert response.status_code == 500
    assert response.json()["error"]["code"] == expected_code
    assert "secret model detail" not in response.text

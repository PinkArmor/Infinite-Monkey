import json
from pathlib import Path

import pytest

from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_analyzer import (
    LLMAnalysisLimitError,
    LLMAnalyzer,
)
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssOutputJsonError,
)


class FakeLLMClient(LLMClient):
    def __init__(
        self, responses: list[str] | None = None, error: Exception | None = None
    ):
        self.responses = list(responses or [])
        self.error = error
        self.prompts: list[str] = []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if self.error is not None:
            raise self.error
        if not self.responses:
            raise AssertionError("FakeLLMClient received an unexpected model call")
        return self.responses.pop(0)


@pytest.fixture
def transaction() -> HttpTransaction:
    return HttpTransaction.model_validate_json(
        (Path(__file__).parent / "fixtures/injection_transaction.json").read_text(
            encoding="utf-8"
        )
    )


def output(
    *,
    classification: str = "insufficient_evidence",
    parameter: str = "q",
    context: str = "HTML_ATTRIBUTE",
    evidence: list[str] | None = None,
    confidence: float = 0.75,
) -> str:
    payload = {
        "classification": classification,
        "xss_type": "reflected",
        "parameter": parameter,
        "context": context,
        "confidence": confidence,
        "evidence": evidence if evidence is not None else ['<input value="monkey">'],
        "explanation": "model text must not enter the public Finding",
        "recommendation": "model text must not enter the public Finding",
    }
    return json.dumps(payload)


def inconclusive_output() -> str:
    return json.dumps(
        {
            "classification": "insufficient_evidence",
            "xss_type": None,
            "parameter": None,
            "context": None,
            "confidence": 0.0,
            "evidence": [],
            "explanation": "The marker alone is inconclusive.",
            "recommendation": "Review the captured response.",
        }
    )


def test_full_pipeline_with_fake_client_returns_public_findings(transaction):
    client = FakeLLMClient(
        [
            output(classification="reflected_xss_candidate", confidence=0.91),
            output(classification="harmless_reflection", confidence=0.62),
            output(confidence=0.44),
        ]
    )

    findings = LLMAnalyzer(client).analyze(transaction)

    assert [finding.weakness for finding in findings] == [
        "Potential Reflected XSS",
        "Reflected Input Assessed as Harmless (Unverified)",
        "Reflected XSS Analysis Inconclusive",
    ]
    assert [finding.confidence for finding in findings] == [0.91, 0.62, 0.44]
    assert [finding.cwe for finding in findings] == ["CWE-79", None, None]
    assert len(client.prompts) == 3
    assert client.responses == []


def test_only_reflected_inputs_are_sent_and_duplicates_keep_source_order(transaction):
    client = FakeLLMClient([output(), output(), output()])

    findings = LLMAnalyzer(client).analyze(transaction)

    assert len(findings) == 3
    descriptions = [finding.evidence[0].description for finding in findings]
    assert "query:'q' occurrence=1" in descriptions[0]
    assert "cookie:'q' occurrence=1" in descriptions[1]
    assert "cookie:'q' occurrence=2" in descriptions[2]
    assert all("selected parameter" in prompt for prompt in client.prompts)
    assert '"location": "query"' in client.prompts[0]
    assert '"location": "cookie"' in client.prompts[1]
    assert '"occurrence": 2' in client.prompts[2]


def test_search_results_script_is_reported_when_the_term_is_not_in_the_body():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/?search=gbgb",
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<script src='/resources/js/searchResults.js'></script>",
            },
        }
    )
    client = FakeLLMClient()

    findings = LLMAnalyzer(client).analyze(transaction)

    assert client.prompts == []
    assert findings[0].weakness == "DOM Sink search"
    assert any(item.weakness == "DOM Sink searchResults.js" for item in findings)
    evidence = findings[0].evidence[0].description
    assert "search is not echoed in the HTTP body" in evidence
    assert "searchResults.js" in evidence


def test_stored_comment_page_is_not_analyzed_as_reflected_or_dom():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/post?postId=2",
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": (
                    "<h1>Stored XSS into anchor href</h1>"
                    "<div class='blog-post'></div>"
                    "<form action='/post/comment' method='POST'>"
                    "<input type='hidden' name='postId' value='2'>"
                    "<textarea name='comment'></textarea>"
                    "<input name='website'>"
                    "</form>"
                    "<img src='/image/blog/posts/55.jpg'>"
                    "<p>2 hours</p>"
                ),
            },
        }
    )
    client = FakeLLMClient()

    findings = LLMAnalyzer(client).analyze(transaction)

    assert client.prompts == []
    assert [item.weakness for item in findings] == ["Stored Comment Form"]
    assert "not a DOM XSS sink" in findings[0].explanation
    assert "comment" in findings[0].evidence[0].description


def test_store_id_script_is_reported_without_a_model_call():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/product?productId=2",
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": (
                    "<script>"
                    "var store = (new URLSearchParams(window.location.search))"
                    ".get('storeId');"
                    "document.write('<option>' + store + '</option>');"
                    "</script>"
                ),
            },
        }
    )
    client = FakeLLMClient()

    findings = LLMAnalyzer(client).analyze(transaction)

    assert client.prompts == []
    assert findings[0].weakness == "Hidden DOM Parameter storeId"
    assert any(item.weakness == "DOM Sink document.write" for item in findings)
    assert "storeId is not in the request" in findings[0].evidence[0].description
    assert "document.write" in findings[0].evidence[0].description


def test_no_reflection_returns_empty_without_calling_model(transaction):
    transaction.response.body = "<p>no supplied input appears here</p>"
    client = FakeLLMClient()

    findings = LLMAnalyzer(client).analyze(transaction)

    assert findings == []
    assert client.prompts == []


def test_static_navigation_path_does_not_produce_second_finding():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": (
                    "https://lab.test/dvwa/vulnerabilities/xss_r/?name=ngay+29%2F09"
                ),
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": (
                    "<li onclick=\"window.location='../../vulnerabilities/xss_r/'\">"
                    '<a href="../../vulnerabilities/xss_r/">XSS reflected</a></li>'
                    "<pre>Hello ngay 29/09</pre>"
                ),
            },
        }
    )
    client = FakeLLMClient([inconclusive_output()])

    findings = LLMAnalyzer(client).analyze(transaction)

    assert len(client.prompts) == 1
    assert len(findings) == 1
    assert "query:'name'" in findings[0].evidence[0].description


def test_sampled_ollama_schema_constrains_evidence_to_selected_excerpts():
    class SchemaAwareModel(ConstrainedLLMClient):
        def __init__(self):
            self.schema = None

        def generate(self, prompt: str) -> str:
            raise AssertionError("Constrained model must use the per-input schema")

        def generate_with_schema(self, prompt: str, schema: dict) -> str:
            self.schema = schema
            selected = schema["properties"]["evidence"]["items"].get("enum")
            return json.dumps(
                {
                    "classification": "reflected_xss_candidate",
                    "xss_type": "reflected",
                    "parameter": "q",
                    "context": "HTML_TEXT",
                    "confidence": 0.5,
                    "evidence": [selected[0] if selected else "paraphrased evidence"],
                    "explanation": "Review the captured reflection.",
                    "recommendation": "Test contextual encoding.",
                }
            )

    transaction = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "https://lab.test/?q=monkey"},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<p>monkey</p>" * 8,
            },
        }
    )
    model = SchemaAwareModel()

    findings = LLMAnalyzer(model).analyze(transaction)

    assert len(findings) == 1
    assert model.schema is not None
    allowed = model.schema["properties"]["evidence"]["items"]["enum"]
    assert len(allowed) <= 5
    assert all("monkey" in item for item in allowed)


def test_model_call_limit_is_checked_before_first_inference(transaction):
    client = FakeLLMClient([output(), output(), output()])

    with pytest.raises(LLMAnalysisLimitError, match="model-call limit"):
        LLMAnalyzer(client, max_model_calls=2).analyze(transaction)

    assert client.prompts == []


@pytest.mark.parametrize("limit", [0, -1])
def test_rejects_nonpositive_model_call_limit(limit):
    with pytest.raises(ValueError, match="positive"):
        LLMAnalyzer(FakeLLMClient(), max_model_calls=limit)


@pytest.mark.parametrize("limit", [True, 1.5, "20", None])
def test_rejects_invalid_model_call_limit_type(limit):
    with pytest.raises(TypeError, match="integer"):
        LLMAnalyzer(FakeLLMClient(), max_model_calls=limit)


def test_prompt_output_is_parsed_and_grounded_for_the_same_input(transaction):
    client = FakeLLMClient(
        [
            output(parameter="invented"),
            output(),
            output(),
        ]
    )

    with pytest.raises(ValueError, match="selected source parameter"):
        LLMAnalyzer(client).analyze(transaction)

    assert len(client.prompts) == 1


@pytest.mark.parametrize("raw", ["not json", "```json\n{}\n```", "{} trailing"])
def test_malformed_model_output_is_not_repaired_or_hidden(transaction, raw):
    client = FakeLLMClient([raw])

    with pytest.raises(XssOutputJsonError):
        LLMAnalyzer(client).analyze(transaction)

    assert len(client.prompts) == 1


def test_client_failure_propagates_and_stops_pipeline(transaction):
    failure = RuntimeError("fake provider unavailable")
    client = FakeLLMClient(error=failure)

    with pytest.raises(RuntimeError, match="fake provider unavailable") as caught:
        LLMAnalyzer(client).analyze(transaction)

    assert caught.value is failure
    assert len(client.prompts) == 1


def test_failure_after_first_result_does_not_return_partial_findings(transaction):
    class FailSecondClient(FakeLLMClient):
        def generate(self, prompt: str) -> str:
            self.prompts.append(prompt)
            if len(self.prompts) == 2:
                raise RuntimeError("second inference failed")
            return output()

    client = FailSecondClient()

    with pytest.raises(RuntimeError, match="second inference failed"):
        LLMAnalyzer(client).analyze(transaction)

    assert len(client.prompts) == 2


def test_model_narrative_does_not_enter_finding(transaction):
    marker = "RAW_MODEL_NARRATIVE_MUST_NOT_REACH_UI"
    raw = json.loads(output())
    raw["explanation"] = marker
    raw["recommendation"] = marker
    client = FakeLLMClient([json.dumps(raw), output(), output()])

    findings = LLMAnalyzer(client).analyze(transaction)

    assert marker not in json.dumps(
        [finding.model_dump(mode="json") for finding in findings]
    )


def test_single_digit_browser_header_does_not_displace_search_query():
    captured = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/?search=a",
                "headers": {"Upgrade-Insecure-Requests": "1"},
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<h1>5 search results for 'a'</h1><div>" + "1" * 25 + "</div>",
            },
        }
    )
    client = FakeLLMClient([inconclusive_output(), inconclusive_output()])

    findings = LLMAnalyzer(client).analyze(captured)

    assert len(client.prompts) == 1
    assert len(findings) == 1
    assert all(
        "Input query:'search'" in item.description
        for finding in findings
        for item in finding.evidence
    )


def test_short_header_html_text_is_filtered_before_model_call():
    captured = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/",
                "headers": {"X-Trace": "monkey"},
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<p>monkey</p>",
            },
        }
    )
    client = FakeLLMClient()

    findings = LLMAnalyzer(client).analyze(captured)

    assert findings == []
    assert client.prompts == []


def test_distinctive_header_attribute_reflection_reaches_model():
    marker = "infinite-monkey-7f91c2"
    captured = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/",
                "headers": {"X-Trace": marker},
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": f'<div data-trace="{marker}">',
            },
        }
    )
    client = FakeLLMClient([inconclusive_output()])

    findings = LLMAnalyzer(client).analyze(captured)

    assert len(client.prompts) == 1
    assert len(findings) == 1
    assert "Input header:'X-Trace'" in findings[0].evidence[0].description


def test_filtered_headers_do_not_consume_model_call_limit():
    captured = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/?q=monkey",
                "headers": {f"X-Noise-{index}": "none" for index in range(30)},
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": '<input value="monkey"><p>none</p>',
            },
        }
    )
    client = FakeLLMClient([inconclusive_output()])

    findings = LLMAnalyzer(client, max_model_calls=1).analyze(captured)

    assert len(client.prompts) == 1
    assert len(findings) == 1
    assert "Input query:'q'" in findings[0].evidence[0].description


def test_twenty_one_eligible_inputs_fail_before_any_model_call():
    query = "&".join(["q=monkey"] * 21)
    captured = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": f"http://lab.local/?{query}"},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": '<input value="monkey">',
            },
        }
    )
    client = FakeLLMClient()

    with pytest.raises(LLMAnalysisLimitError, match="model-call limit"):
        LLMAnalyzer(client).analyze(captured)

    assert client.prompts == []


def test_higher_scored_header_is_analyzed_before_lower_scored_query():
    marker = "infinite-monkey-7f91c2"
    captured = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/?q=x",
                "headers": {"X-Trace": marker},
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": f'<p>x</p><div data-trace="{marker}">',
            },
        }
    )
    client = FakeLLMClient([inconclusive_output(), inconclusive_output()])

    findings = LLMAnalyzer(client).analyze(captured)

    assert [
        finding.evidence[0].description.split(" occurrence=")[0] for finding in findings
    ] == [
        "Input header:'X-Trace'",
        "Input query:'q'",
    ]


def test_selected_evidence_is_the_same_in_prompt_grounding_and_finding():
    captured = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "http://lab.local/?search=a"},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": (
                    "<h1>5 search results for 'a'</h1>"
                    + "<p>Nokia Apps data cats</p>" * 8
                ),
            },
        }
    )
    client = FakeLLMClient([inconclusive_output()])

    findings = LLMAnalyzer(client).analyze(captured)

    prompt_data = json.loads(
        client.prompts[0]
        .split("BEGIN_UNTRUSTED_XSS_EVIDENCE_JSON\n", 1)[1]
        .split("\nEND_UNTRUSTED_XSS_EVIDENCE_JSON", 1)[0]
    )
    selected = prompt_data["reflection"]["locations"]
    assert len(selected) == len(findings[0].evidence) == 5
    assert prompt_data["reflection"]["observed_count"] > 5
    assert prompt_data["reflection"]["evidence_sampled"] is True
    assert "search results for 'a'" in selected[0]["excerpt"]
    assert [
        item.description.split(": ", 1)[1].split("\n", 1)[0]
        for item in findings[0].evidence
    ] == [entry["excerpt"] for entry in selected]


def test_model_cannot_cite_original_occurrence_omitted_from_selected_evidence():
    body = "".join(f"<p>item-{index} monkey</p>" for index in range(6))
    last_offset = body.rindex("monkey")
    omitted_excerpt = body[max(0, last_offset - 40) : last_offset + 6 + 40]
    captured = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "http://lab.local/?q=monkey"},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": body,
            },
        }
    )
    client = FakeLLMClient(
        [
            output(
                classification="reflected_xss_candidate",
                context="HTML_TEXT",
                evidence=[omitted_excerpt],
            )
        ]
    )

    with pytest.raises(XssOutputGroundingError, match="source reflection excerpt"):
        LLMAnalyzer(client).analyze(captured)

    prompt_data = json.loads(
        client.prompts[0]
        .split("BEGIN_UNTRUSTED_XSS_EVIDENCE_JSON\n", 1)[1]
        .split("\nEND_UNTRUSTED_XSS_EVIDENCE_JSON", 1)[0]
    )
    assert omitted_excerpt not in {
        location["excerpt"] for location in prompt_data["reflection"]["locations"]
    }

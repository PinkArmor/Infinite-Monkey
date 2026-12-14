import html
import json
import time

from fastapi.testclient import TestClient

from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClientError
from app.domain.models.http_transaction import HeaderEntry
from app.main import create_app
from app.services.xss_active_service import XssActiveService, _ProbeResponse


class FakeDecisionClient(ConstrainedLLMClient):
    def __init__(self, *outputs: dict | str):
        self.outputs = list(outputs)
        self.calls: list[tuple[str, dict]] = []

    def generate(self, prompt: str) -> str:
        raise AssertionError("Active agent must use constrained generation")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        self.calls.append((prompt, schema))
        if not self.outputs:
            return json.dumps(
                {
                    "next_action": "STOP",
                    "payload_id": None,
                    "evidence_ids": [],
                    "reason": "No further action is warranted.",
                    "stop_reason": "No configured decision.",
                }
            )
        output = self.outputs.pop(0)
        return output if isinstance(output, str) else json.dumps(output)


class FakeSender:
    def __init__(self, mode: str):
        self.mode = mode
        self.payloads: list[str] = []
        self.forms: list = []

    def send(self, transaction, target, payload, form=None):
        self.forms.append(form)
        self.payloads.append(payload)
        headers = [HeaderEntry(name="Content-Type", value="text/html")]
        if self.mode == "none":
            body = "<html><body><p>No reflected input here.</p></body></html>"
        elif self.mode == "encoded":
            body = (
                f"<html><body><p>{html.escape(payload, quote=True)}</p></body></html>"
            )
        elif self.mode == "block-onerror":
            body = (
                "<html><body>"
                f"<p data-filter='block-onerror'>Hello {payload}</p>"
                "</body></html>"
            )
            headers.extend(
                [
                    HeaderEntry(
                        name="X-Infinite-Monkey-Transform",
                        value="block-onerror",
                    ),
                    HeaderEntry(
                        name="X-Infinite-Monkey-Filter-Hint",
                        value="onerror_blocked",
                    ),
                ]
            )
        else:
            body = f"<html><body><p>Hello {payload}</p></body></html>"
        return _ProbeResponse(
            status_code=200,
            headers=tuple(headers),
            body=body,
            content_type="text/html",
        )


def transaction(
    path: str = "/xss/html", body: str | None = None, query: str = "q=seed"
) -> dict:
    return {
        "request": {
            "method": "GET",
            "url": f"http://127.0.0.1:9001{path}?{query}",
            "header_entries": [{"name": "Accept", "value": "text/html"}],
        },
        "response": {
            "status_code": 200,
            "header_entries": [{"name": "Content-Type", "value": "text/html"}],
            "body": body or "<html><body><p>seed</p></body></html>",
        },
    }


def active_client(
    fake_llm: FakeDecisionClient,
    sender: FakeSender,
) -> TestClient:
    service = XssActiveService(fake_llm, sender=sender)
    return TestClient(create_app(xss_active_service=service))


def create_plan(client: TestClient, payload: dict) -> dict:
    response = client.post("/api/v1/xss/active/plan", json={"transaction": payload})
    assert response.status_code == 200, response.text
    return response.json()


def start_run(client: TestClient, plan: dict) -> dict:
    response = client.post(
        "/api/v1/xss/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": plan["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def wait_done(client: TestClient, run_id: str) -> dict:
    for _ in range(100):
        body = client.get(f"/api/v1/xss/active/runs/{run_id}").json()
        if body["state"] in {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}:
            return body
        time.sleep(0.02)
    raise AssertionError("active run did not finish")


def test_dom_search_source_opens_browser_verify_without_an_http_marker():
    page = """
    <html><body>
    <script>
    function trackSearch(query) {
        document.write('<img src="/tracker.gif?searchTerms=' + query + '">');
    }
    var query = (new URLSearchParams(window.location.search)).get('search');
    if (query) { trackSearch(query); }
    </script>
    </body></html>
    """
    with active_client(FakeDecisionClient(), FakeSender("none")) as client:
        plan = create_plan(
            client,
            transaction("/", body=page, query="search=Attendance"),
        )
        assert plan["candidates"][0]["name"] == "search"
        final = wait_done(client, start_run(client, plan)["run_id"])

    assert final["request_budget_used"] == 1
    assert final["model_decisions_used"] == 0
    assert final["evidence_summary"]["reflection_status"] == "dom_source"
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert "document.write" in final["result"]["explanation"]


def test_reflected_dom_script_asks_qwen_then_sends_the_lab_payload():
    page = "<script src='/resources/js/searchResults.js'></script>"
    llm = FakeDecisionClient(
        {"dom_sink": "yes", "reason": "eval reads window.location.search."}
    )
    sender = FakeSender("none")
    with active_client(llm, sender) as client:
        final = wait_done(
            client,
            start_run(
                client,
                create_plan(
                    client,
                    transaction(
                        "/",
                        body=page,
                        query="search=mckesson",
                    ),
                ),
            )["run_id"],
        )

    assert final["request_budget_used"] == 2
    assert final["request_budget_total"] == 5
    assert final["model_decisions_used"] == 1
    assert final["model_decisions_total"] == 3
    assert "XSS_DOM_SCRIPT_CONFIRM_V1" in llm.calls[0][0]
    assert '\\"-alert(1)}//' in sender.payloads
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert "qwen_confirmed_dom_sink" in final["result"]["limitations"]


def test_plan_adds_store_id_when_the_page_script_reads_it():
    page = """
    <html><body>
    <script>
    var store = (new URLSearchParams(window.location.search)).get('storeId');
    document.write('<option>' + store + '</option>');
    </script>
    </body></html>
    """
    with active_client(FakeDecisionClient(), FakeSender("none")) as client:
        plan = create_plan(
            client, transaction("/product", body=page, query="productId=1")
        )
    assert [item["name"] for item in plan["candidates"]][0] == "storeId"


def test_product_id_run_probes_the_hidden_store_id_payload():
    page = """
    <html><body>
    <script>
    var store = (new URLSearchParams(window.location.search)).get('storeId');
    document.write('<option>' + store + '</option>');
    </script>
    </body></html>
    """
    sender = FakeSender("none")
    with active_client(FakeDecisionClient(), sender) as client:
        plan = create_plan(
            client, transaction("/product", body=page, query="productId=2")
        )
        product = next(
            item for item in plan["candidates"] if item["name"] == "productId"
        )
        response = client.post(
            "/api/v1/xss/active/runs",
            json={
                "plan_id": plan["plan_id"],
                "candidate_id": product["candidate_id"],
                "user_confirmed": True,
            },
        )
        assert response.status_code == 200, response.text
        final = wait_done(client, response.json()["run_id"])
    assert final["model_decisions_used"] == 0
    assert final["request_budget_used"] == 1
    assert sender.payloads == ['"></select><img src=1 onerror=alert(1)>']
    assert final["selected_candidate"]["name"] == "storeId"
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert "storeId" in final["result"]["explanation"]


def test_url_field_marker_is_an_http_url_and_does_not_send_a_second_probe():
    page = """
    <html><body>
    <form action="/post/comment" method="POST">
    <input type="hidden" name="csrf" value="tok">
    <input name="website" value="">
    <textarea name="comment"></textarea>
    </form>
    </body></html>
    """
    fake_llm = FakeDecisionClient(_stored_yes())
    sender = FakeSender("html")
    with active_client(fake_llm, sender) as client:
        plan = create_plan(client, transaction("/post", body=page, query="postId=4"))
        chosen = next(item for item in plan["candidates"] if item["name"] == "website")
        response = client.post(
            "/api/v1/xss/active/runs",
            json={
                "plan_id": plan["plan_id"],
                "candidate_id": chosen["candidate_id"],
                "user_confirmed": True,
            },
        )
        assert response.status_code == 200, response.text
        final = wait_done(client, response.json()["run_id"])
    assert len(fake_llm.calls) == 1
    assert final["model_decisions_used"] == 1
    assert final["model_decisions_total"] == 3
    assert final["request_budget_used"] == 1
    assert len(sender.payloads) == 1
    assert sender.payloads[0].startswith("https://example.com/im-")
    assert final["result"]["final_classification"] in {
        "reflected_but_needs_bypass_attempt",
        "active_reflection_evidence",
        "possible_xss_needs_browser_verify",
    }


def _stored_yes() -> dict:
    return {
        "stored_xss": "yes",
        "reason": "The comment is stored and rendered after the form post.",
    }


def test_comment_form_without_an_http_marker_stays_open_for_the_browser():
    page = """
    <html><body>
    <form action="/post/comment" method="POST">
    <input type="hidden" name="csrf" value="tok">
    <input type="hidden" name="postId" value="3">
    <textarea name="comment"></textarea>
    </form>
    </body></html>
    """
    fake_llm = FakeDecisionClient(_stored_yes())
    with active_client(fake_llm, FakeSender("none")) as client:
        plan = create_plan(client, transaction("/post", body=page, query="postId=3"))
        assert plan["candidates"][0]["name"] == "comment"
        final = wait_done(client, start_run(client, plan)["run_id"])
    assert len(fake_llm.calls) == 1
    assert "XSS_STORED_CONFIRM_V1" in fake_llm.calls[0][0]
    assert final["model_decisions_used"] == 1
    assert final["model_decisions_total"] == 3
    assert final["request_budget_used"] == 1
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert "comment" in final["result"]["explanation"]


def test_stored_comment_script_opens_browser_verify_without_an_http_marker():
    page = """
    <html><body>
    <form action="/post/comment" method="POST">
    <input type="hidden" name="csrf" value="tok">
    <input type="hidden" name="postId" value="3">
    <textarea name="comment"></textarea>
    </form>
    <span id="user-comments"></span>
    <script>loadComments('/post/comment')</script>
    </body></html>
    """
    fake_llm = FakeDecisionClient(_stored_yes())
    sender = FakeSender("none")
    with active_client(fake_llm, sender) as client:
        plan = create_plan(client, transaction("/post", body=page, query="postId=3"))
        assert plan["candidates"][0]["name"] == "comment"
        final = wait_done(client, start_run(client, plan)["run_id"])
    assert len(fake_llm.calls) == 1
    assert final["model_decisions_used"] == 1
    assert final["model_decisions_total"] == 3
    assert final["request_budget_used"] == 2
    assert "<><img src=1 onerror=alert(1)>" in sender.payloads[1]
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert "loadComments" in final["result"]["explanation"]


def test_return_path_stays_the_probe_when_a_form_is_also_on_the_page():
    page = """
    <html><body>
    <a id="backLink" href="/">Back</a>
    <form action="/feedback/submit" method="POST">
    <textarea name="comment"></textarea>
    </form>
    <script>
    var params = new URLSearchParams(window.location.search);
    $('#backLink').attr("href", params.get('returnPath'));
    </script>
    </body></html>
    """
    fake_llm = FakeDecisionClient()
    with active_client(fake_llm, FakeSender("none")) as client:
        plan = create_plan(
            client, transaction("/feedback", body=page, query="returnPath=/")
        )
        chosen = next(
            item for item in plan["candidates"] if item["name"] == "returnPath"
        )
        response = client.post(
            "/api/v1/xss/active/runs",
            json={
                "plan_id": plan["plan_id"],
                "candidate_id": chosen["candidate_id"],
                "user_confirmed": True,
            },
        )
        assert response.status_code == 200, response.text
        final = wait_done(client, response.json()["run_id"])
    assert fake_llm.calls == []
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert "returnPath" in final["result"]["explanation"]


def test_jquery_href_sink_opens_browser_verify_without_an_http_marker():
    page = """
    <html><body>
    <a id="backLink" href="/">Back</a>
    <script>
    var returnPath = (new URLSearchParams(window.location.search)).get('returnPath');
    $('#backLink').attr('href', returnPath);
    </script>
    </body></html>
    """
    with active_client(FakeDecisionClient(), FakeSender("none")) as client:
        final = wait_done(
            client,
            start_run(
                client,
                create_plan(
                    client, transaction("/feedback", body=page, query="returnPath=/")
                ),
            )["run_id"],
        )
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert final["evidence_summary"]["verification_status"] == "passed"


def test_none_route_stops_after_marker_probe_without_qwen():
    fake_llm = FakeDecisionClient()
    sender = FakeSender("none")
    with active_client(fake_llm, sender) as client:
        plan = create_plan(client, transaction("/xss/none"))
        assert plan["allowed_actions"] == [
            "STOP",
            "SEND_CONTEXT_PROBE",
            "SEND_DIFFERENTIAL_PROBE",
            "REQUEST_VERIFICATION",
            "REQUEST_BYPASS",
        ]
        run = start_run(client, plan)
        final = wait_done(client, run["run_id"])

    assert final["state"] == "COMPLETED"
    assert final["result"]["final_classification"] == "no_active_reflection_signal"
    assert final["request_budget_used"] == 1
    assert final["model_decisions_used"] == 0
    assert fake_llm.calls == []
    assert len(sender.payloads) == 1


def test_html_route_records_qwen_decision_and_fresh_token_verification():
    fake_llm = FakeDecisionClient(
        {
            "next_action": "REQUEST_VERIFICATION",
            "payload_id": None,
            "evidence_ids": ["e1_1", "e2_1"],
            "reason": "Stable reflection was observed in HTML text.",
            "stop_reason": None,
        },
        {
            "next_action": "REQUEST_VERIFICATION",
            "payload_id": None,
            "evidence_ids": [],
            "reason": "Ask for another verification.",
            "stop_reason": None,
        },
    )
    sender = FakeSender("html")
    with active_client(fake_llm, sender) as client:
        plan = create_plan(client, transaction("/xss/html"))
        run = start_run(client, plan)
        final = wait_done(client, run["run_id"])

    assert final["state"] == "COMPLETED"
    assert final["request_budget_used"] == 3
    assert final["request_budget_total"] == 5
    assert final["model_decisions_used"] == 2
    assert "llm_requested_bypass" in final["result"]["limitations"]
    assert final["result"]["final_classification"] in {
        "reflected_but_needs_bypass_attempt",
        "possible_xss_needs_browser_verify",
    }
    assert any(item["source"] == "qwen" for item in final["decision_trace"])
    assert any(item["source"] == "verifier" for item in final["decision_trace"])
    assert len(fake_llm.calls) == 2
    prompt, schema = fake_llm.calls[0]
    assert "META-PROMPT: XSS_ACTIVE_DECISION_V1" in prompt
    assert "Input contract:" in prompt
    assert "Decision policy:" in prompt
    assert "Output contract:" in prompt
    assert "Self-check before output:" in prompt
    assert "UNTRUSTED ACTIVE FACTS START" in prompt
    assert "UNTRUSTED ACTIVE FACTS END" in prompt
    assert "Forbidden claims" in prompt
    assert "payload_catalog" in prompt
    assert "allowed_actions" in prompt
    assert "SEND_CONTEXT_PROBE" in schema["properties"]["next_action"]["enum"]
    assert "REQUEST_BYPASS" in schema["properties"]["next_action"]["enum"]


def test_qwen_opens_bypass_only_for_a_characteristic_filter():
    decision = {
        "next_action": "REQUEST_BYPASS",
        "payload_id": None,
        "evidence_ids": [],
        "reason": "Angle brackets came back HTML-entity encoded.",
        "stop_reason": None,
    }
    encoded_llm = FakeDecisionClient(decision)
    encoded_sender = FakeSender("encoded")
    with active_client(encoded_llm, encoded_sender) as client:
        final = wait_done(
            client,
            start_run(client, create_plan(client, transaction("/xss/encoded")))[
                "run_id"
            ],
        )
    assert final["result"]["final_classification"] == "harmless_encoded_reflection"
    assert "llm_requested_bypass" in final["result"]["limitations"]
    assert any(
        item["proposed_action"] == "REQUEST_BYPASS"
        and item["policy_result"] == "accepted"
        for item in final["decision_trace"]
    )
    assert "characteristic_filter" in encoded_llm.calls[0][0]
    assert "When characteristic_filter is not null" in encoded_llm.calls[0][0]
    assert "reflection_script" in encoded_llm.calls[0][0]
    assert "REQUEST_VERIFICATION is the wrong action" in encoded_llm.calls[0][0]

    raw_llm = FakeDecisionClient(dict(decision))
    with active_client(raw_llm, FakeSender("html")) as client:
        raw = wait_done(
            client,
            start_run(client, create_plan(client, transaction("/xss/html")))["run_id"],
        )
    # The ungrounded request is rejected, and the run does not end there without a next
    # step: it continues with the deterministic fresh-token verification.
    stages = [item["stage"] for item in raw["decision_trace"]]
    rejected = next(
        index
        for index, item in enumerate(raw["decision_trace"])
        if item["rejection_code"] == "BYPASS_NOT_GROUNDED"
    )
    assert "fresh_token_verification" in stages[rejected:]
    assert raw["request_budget_used"] == 3
    assert raw["result"]["final_classification"] in {
        "reflected_but_needs_bypass_attempt",
        "possible_xss_needs_browser_verify",
    }


def test_dom_sink_keeps_browser_confirm_when_qwen_asks_for_bypass():
    page = """
    <html><body>
    <script>
    function trackSearch(query) {
        document.write('<img src="/tracker.gif?searchTerms=' + query + '">');
    }
    var query = (new URLSearchParams(window.location.search)).get('search');
    if (query) { trackSearch(query); }
    </script>
    </body></html>
    """
    fake_llm = FakeDecisionClient(
        {
            "next_action": "REQUEST_BYPASS",
            "payload_id": None,
            "evidence_ids": [],
            "reason": "The HTTP copy is encoded.",
            "stop_reason": None,
        }
    )
    with active_client(fake_llm, FakeSender("encoded")) as client:
        final = wait_done(
            client,
            start_run(
                client,
                create_plan(
                    client, transaction("/xss/dom", body=page, query="search=seed")
                ),
            )["run_id"],
        )
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert "llm_requested_bypass" not in (final["result"]["limitations"] or [])
    assert any(
        item["rejection_code"] == "BYPASS_NOT_FOR_DOM_SINK"
        for item in final["decision_trace"]
    )


def test_invalid_qwen_output_is_rejected_without_model_probe():
    fake_llm = FakeDecisionClient('{"next_action":"INVENTED"}')
    sender = FakeSender("html")
    with active_client(fake_llm, sender) as client:
        plan = create_plan(client, transaction("/xss/html"))
        run = start_run(client, plan)
        final = wait_done(client, run["run_id"])

    assert final["state"] == "FAILED"
    assert final["request_budget_used"] == 2
    assert any(
        item["rejection_code"] == "MODEL_OUTPUT_REJECTED"
        for item in final["decision_trace"]
    )


def test_active_plan_allows_online_http_targets_without_sending():
    fake_llm = FakeDecisionClient()
    sender = FakeSender("html")
    payload = transaction("/xss/html")
    payload["request"]["url"] = "https://example.test/xss/html?q=seed"
    with active_client(fake_llm, sender) as client:
        response = client.post("/api/v1/xss/active/plan", json={"transaction": payload})

    assert response.status_code == 200
    assert (
        response.json()["preview"]
        == "Active XSS plan. Select exactly one candidate input."
    )
    assert sender.payloads == []


def test_active_plan_rejects_non_http_targets_before_sending():
    fake_llm = FakeDecisionClient()
    sender = FakeSender("html")
    payload = transaction("/xss/html")
    payload["request"]["url"] = "ftp://example.test/xss/html?q=seed"
    with active_client(fake_llm, sender) as client:
        response = client.post("/api/v1/xss/active/plan", json={"transaction": payload})

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "ACTIVE_ORIGIN_NOT_ALLOWED"
    assert sender.payloads == []


def test_model_failure_does_not_fabricate_verification_or_xss():
    class UnavailableModel(FakeDecisionClient):
        def generate_with_schema(self, prompt, schema):
            raise LLMClientError("unavailable")

    with active_client(UnavailableModel(), FakeSender("encoded")) as client:
        run = start_run(client, create_plan(client, transaction("/xss/encoded")))
        final = wait_done(client, run["run_id"])
    assert final["request_budget_used"] == 2
    assert final["evidence_summary"]["verification_status"] == "not_run"
    assert final["evidence_summary"]["differential_status"] == "not_tested"
    assert final["evidence_summary"]["structural_status"] != "risky_context_observed"
    assert final["state"] == "FAILED"
    assert final["result"]["final_classification"] == "inconclusive"
    assert "MODEL_DECISION_FAILED" in final["result"]["limitations"]


def test_stop_does_not_claim_verification():
    with active_client(FakeDecisionClient(), FakeSender("html")) as client:
        run = start_run(client, create_plan(client, transaction()))
        final = wait_done(client, run["run_id"])
    assert final["request_budget_used"] == 2
    assert final["evidence_summary"]["verification_status"] == "not_run"
    assert final["result"]["final_classification"] == "active_reflection_evidence"


def verification_decision():
    return {
        "next_action": "REQUEST_VERIFICATION",
        "payload_id": None,
        "evidence_ids": ["e2_1"],
        "reason": "Recheck observed reflection.",
        "stop_reason": None,
    }


BLOG_FORM = (
    "<html><body><form action='/post/comment' method='POST'>"
    '<input type="hidden" name="csrf" value="tok">'
    '<input type="hidden" name="postId" value="3">'
    '<textarea name="comment"></textarea>'
    '<input type="text" name="name">'
    '<input type="email" name="email">'
    '<input type="text" name="website">'
    "</form></body></html>"
)


def test_identifier_param_uses_response_form_without_an_llm_call():
    sender = FakeSender("html")
    fake_llm = FakeDecisionClient(verification_decision())
    with active_client(
        fake_llm,
        sender,
    ) as client:
        plan = create_plan(
            client, transaction("/post", body=BLOG_FORM, query="postId=3")
        )
        assert [item["name"] for item in plan["candidates"]] == ["comment", "website"]
        run = start_run(client, plan)
        final = wait_done(client, run["run_id"])

    assert all(
        form is not None and form.target_name == "comment" for form in sender.forms
    )
    assert fake_llm.calls
    assert all(
        "XSS_ACTIVE_INPUT_SELECTION" not in prompt for prompt, _schema in fake_llm.calls
    )
    assert final["decision_trace"][0]["source"] == "rule"
    assert final["decision_trace"][0]["stage"] == "input_selection"
    assert "comment" in final["decision_trace"][0]["reason"]
    assert final["model_decisions_used"] == 2
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )


def test_unknown_search_like_name_stays_on_the_parameter():
    sender = FakeSender("html")
    fake_llm = FakeDecisionClient(
        {
            "reflectable": "yes",
            "tag": "SEARCH_LIKE",
            "reason": "keywords is the plural of keyword.",
        },
        verification_decision(),
    )
    with active_client(fake_llm, sender) as client:
        run = start_run(
            client,
            create_plan(
                client,
                transaction("/search", body=BLOG_FORM, query="keywords=hello"),
            ),
        )
        final = wait_done(client, run["run_id"])

    prompt, _schema = fake_llm.calls[0]
    assert "XSS_PARAM_RULE_GENERALIZATION_V1" in prompt
    assert "keywords" in prompt
    assert "keyword" in prompt
    assert sender.forms
    assert all(form is None for form in sender.forms)
    assert final["decision_trace"][0]["stage"] == "input_generalization"
    assert final["decision_trace"][0]["source"] == "qwen"
    assert final["model_decisions_used"] == 2


def test_unknown_date_name_falls_through_to_the_response_form():
    sender = FakeSender("html")
    fake_llm = FakeDecisionClient(
        {
            "reflectable": "no",
            "tag": "NONE",
            "reason": "year is a date filter.",
        },
        verification_decision(),
    )
    with active_client(fake_llm, sender) as client:
        run = start_run(
            client,
            create_plan(
                client, transaction("/search", body=BLOG_FORM, query="year=2020")
            ),
        )
        final = wait_done(client, run["run_id"])

    assert fake_llm.calls[0][0].count("XSS_PARAM_RULE_GENERALIZATION_V1") == 1
    assert all(
        form is not None and form.target_name == "comment" for form in sender.forms
    )
    assert final["decision_trace"][0]["stage"] == "input_generalization"
    assert "comment" in final["decision_trace"][1]["reason"]
    assert final["model_decisions_used"] == 2


def test_encoded_search_box_still_opens_browser_when_the_script_writes_it():
    page = """
    <html><body>
    <script>
    var query = (new URLSearchParams(window.location.search)).get('search');
    if (query) { document.write('<img src="/tracker?q=' + query + '">'); }
    </script>
    </body></html>
    """
    with active_client(
        FakeDecisionClient(verification_decision()), FakeSender("encoded")
    ) as client:
        final = wait_done(
            client,
            start_run(
                client,
                create_plan(
                    client, transaction("/", body=page, query="search=Attendance")
                ),
            )["run_id"],
        )
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert "document.write" in final["result"]["explanation"]


def test_encoded_reflection_verified_is_not_risky_or_a_bypass():
    with active_client(
        FakeDecisionClient(verification_decision()), FakeSender("encoded")
    ) as client:
        run = start_run(client, create_plan(client, transaction("/xss/encoded")))
        final = wait_done(client, run["run_id"])
    assert final["request_budget_used"] == 3
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert final["evidence_summary"]["differential_status"] == "not_tested"
    assert final["evidence_summary"]["structural_status"] != "risky_context_observed"
    assert final["result"]["final_classification"] == "harmless_encoded_reflection"
    # The unchanged hex token must not be counted as four encoding variants.
    assert len([e for e in final["evidence"] if e["request_number"] == 1]) == 1
    assert final["evidence"][0]["transformation_status"] == "none"


def test_filter_hint_is_not_treated_as_harmless_encoding():
    with active_client(
        FakeDecisionClient(verification_decision()), FakeSender("block-onerror")
    ) as client:
        run = start_run(
            client,
            create_plan(client, transaction("/xss/filter/block-onerror")),
        )
        final = wait_done(client, run["run_id"])

    assert final["request_budget_used"] == 3
    assert final["evidence_summary"]["reflection_status"] == "observed"
    assert final["evidence_summary"]["transformation_status"] == "onerror_blocked"
    assert final["evidence_summary"]["verification_status"] == "passed"
    assert final["result"]["final_classification"] in {
        "possible_xss_needs_browser_verify",
        "reflected_but_needs_bypass_attempt",
    }
    assert final["result"]["final_classification"] != "harmless_encoded_reflection"


def test_verification_without_reflection_does_not_pass():
    class DisappearingReflection(FakeSender):
        def send(self, transaction, target, payload, form=None):
            if len(self.payloads) == 2:
                self.mode = "none"
            return super().send(transaction, target, payload, form=form)

    with active_client(
        FakeDecisionClient(verification_decision()), DisappearingReflection("html")
    ) as client:
        run = start_run(client, create_plan(client, transaction()))
        final = wait_done(client, run["run_id"])
    assert final["request_budget_used"] == 3
    assert final["evidence_summary"]["verification_status"] == "failed"
    assert (
        final["result"]["final_classification"] != "possible_xss_needs_browser_verify"
    )


def test_risky_html_context_stays_browser_verify_when_recheck_uses_another_probe():
    """A later attribute probe must not hide an earlier risky HTML reflection."""
    attribute_probe = {
        "next_action": "SEND_CONTEXT_PROBE",
        "payload_id": "attribute_boundary_probe",
        "evidence_ids": ["e2_1"],
        "reason": "Check attribute boundaries.",
        "stop_reason": None,
    }
    repeat_html = {
        "next_action": "SEND_CONTEXT_PROBE",
        "payload_id": "html_text_inert_structure_probe",
        "evidence_ids": ["e2_1", "e3_1"],
        "reason": "The inert structure is still unclear.",
        "stop_reason": None,
    }
    with active_client(
        FakeDecisionClient(attribute_probe, repeat_html), FakeSender("html")
    ) as client:
        run = start_run(client, create_plan(client, transaction()))
        final = wait_done(client, run["run_id"])

    assert final["evidence_summary"]["structural_status"] == "risky_context_observed"
    assert final["evidence_summary"]["transformation_status"] == "none"
    assert final["evidence_summary"]["verification_status"] == "passed"
    verify = [
        step for step in final["steps"] if step["action"] == "REQUEST_VERIFICATION"
    ]
    assert verify[-1]["payload_id"] == "attribute_boundary_probe"
    assert (
        final["result"]["final_classification"] == "possible_xss_needs_browser_verify"
    )
    assert final["result"]["observation_confidence"] == 0.7


def test_second_model_stop_does_not_send_verification():
    probe = {
        "next_action": "SEND_CONTEXT_PROBE",
        "payload_id": "attribute_boundary_probe",
        "evidence_ids": ["e2_1"],
        "reason": "Check delimiters.",
        "stop_reason": None,
    }
    with active_client(FakeDecisionClient(probe), FakeSender("html")) as client:
        run = start_run(client, create_plan(client, transaction()))
        final = wait_done(client, run["run_id"])
    assert final["request_budget_used"] == 3
    assert final["model_decisions_used"] == 2
    assert final["evidence_summary"]["verification_status"] == "not_run"

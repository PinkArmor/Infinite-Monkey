import json

from fastapi.testclient import TestClient

from app.domain.models.bug_boundary import BugTriageRequest
from app.main import create_app
from app.services.bug_boundary_service import BugBoundaryService
from app.services.ssti_active_service import SstiActiveService, _rendered_excerpt
from app.services.ssti_engines import render_jinja
from app.services.ssti_lab_sheet import labs, notes_path
from app.services.ssti_payload_catalog import load_families
from app.services.xss_active_service import _ProbeResponse

POLYGLOT = "${{<%[%'\"}}%\\"


class FakeSender:
    def __init__(self, bodies: dict[str, str]):
        self.bodies = bodies
        self.sent: list[str] = []

    def send(self, transaction, target, payload, form=None):
        self.sent.append(payload)
        body = self.bodies.get(payload, f"<html><body><p>{payload}</p></body></html>")
        return _ProbeResponse(
            status_code=200,
            headers=(),
            body=body,
            content_type="text/html",
            final_url=transaction.request.url,
            redirect_hops=0,
            request_method="GET",
            request_url=transaction.request.url,
            request_body="",
        )


class FakeModel:
    def __init__(self, payload_id: str | list[str]):
        self.ids = [payload_id] if isinstance(payload_id, str) else list(payload_id)
        self.prompts: list[str] = []
        self.calls = 0

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        self.prompts.append(prompt)
        self.calls += 1
        properties = schema["properties"]
        if "order" in properties:
            return json.dumps(
                {"order": properties["order"]["items"]["enum"], "reason": "guess"}
            )
        assert properties["payload_id"]["enum"]
        payload_id = self.ids[min(self.calls - 1, len(self.ids) - 1)]
        return json.dumps({"payload_id": payload_id, "reason": "guess"})


def without_engine_header(payload: dict) -> dict:
    payload["response"]["header_entries"] = [
        {"name": "Content-Type", "value": "text/html"}
    ]
    return payload


def form_transaction(url: str, body: str, response: str) -> dict:
    payload = transaction(url, response)
    payload["request"]["method"] = "POST"
    payload["request"]["body"] = body
    payload["request"]["header_entries"] = [
        {"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
        {"name": "Cookie", "value": "session=abc"},
        *payload["request"]["header_entries"],
    ]
    return payload


def transaction(url: str, body: str) -> dict:
    return {
        "request": {
            "method": "GET",
            "url": url,
            "header_entries": [{"name": "Accept", "value": "text/html"}],
        },
        "response": {
            "status_code": 200,
            "header_entries": [
                {"name": "Content-Type", "value": "text/html"},
                {"name": "Server", "value": "Werkzeug/3.0.0"},
            ],
            "body": body,
        },
    }


def test_choosing_ssti_returns_a_finding_without_a_model():
    client = TestClient(create_app())
    response = client.post(
        "/api/v1/ssti/analyze",
        json=transaction(
            "http://127.0.0.1:9002/ssti/jinja?message=hi",
            "<html><body><p>hi</p><!-- engine:Jinja2 --></body></html>",
        ),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["findings"][0]["weakness"] == "Server-Side Template Injection"
    lines = body["findings"][0]["explanation"].splitlines()
    assert "Engine hint: Jinja2." in lines
    assert "OWASP: A03:2021 Injection" in lines
    vector = "Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
    assert vector in lines
    assert "message" in body["findings"][0]["evidence"][1]["description"]
    assert body["analysis_scope"]["analyzed_candidates"] == 1


def test_catalog_is_phase_one_arithmetic_only():
    families = load_families()
    assert [item.family_id for item in families] == [
        "polyglot",
        "brace_multiply",
        "brace_string_multiply",
        "dollar_multiply",
        "erb_multiply",
        "smarty_multiply",
        "tornado_breakout",
        "django_widthratio",
    ]
    blob = " ".join(payload for item in families for payload in item.payloads)
    assert "popen" not in blob
    assert "passwd" not in blob
    assert "debug" not in blob
    assert "secret" not in blob
    assert labs()[0].parameter == "message"
    assert notes_path().name == "blog_ssti_ahihi.md"


def test_jinja_renderer_keeps_non_math_text():
    import jinja2

    assert jinja2.__version__
    assert render_jinja("{{7*7}}") == "49"
    assert render_jinja("{{7*'7'}}") == "7777777"
    assert render_jinja("{{7*7}}extra") != "49"


def test_jinja_lab_sends_the_model_probe():
    sender = FakeSender(
        {
            "{{7*7}}": "<html><body><p>49</p><!-- engine:Jinja2 --></html>",
            "{{7*'7'}}": "<html><body><p>7777777</p><!-- engine:Jinja2 --></html>",
        }
    )
    model = FakeModel("brace_multiply")
    page = "<html><body><p>hi</p><style>UNRELATED-STYLESHEET</style></body></html>"
    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(model, sender=sender),
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": transaction(
                "http://127.0.0.1:9002/ssti/jinja?message=hi", page
            )
        },
    )
    assert planned.status_code == 200, planned.text
    plan = planned.json()
    assert plan["candidates"][0]["name"] == "message"
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": plan["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    run = started.json()
    assert sender.sent == ["{{7*7}}", "{{7*'7'}}"]
    assert model.prompts
    assert "technology_hint: Jinja2" in model.prompts[0]
    assert "rule_suggestion: brace_multiply" in model.prompts[0]
    assert "UNRELATED-STYLESHEET" not in model.prompts[0]
    assert run["model_decisions_used"] == 1
    assert run["model_decisions_total"] == 1
    assert run["request_budget_used"] == 2
    assert run["request_budget_total"] == 3
    assert run["result"]["final_classification"] == "template_evaluated"
    assert run["result"]["ssti_family"] == "Jinja2"
    confirmed = client.post(f"/api/v1/ssti/active/runs/{run['run_id']}/confirm")
    assert confirmed.status_code == 200, confirmed.text
    verdict = confirmed.json()
    assert verdict["verdict"] == "confirmed_ssti"
    assert verdict["evidence"][0]["summary"] == "Attack page contains 7777777."
    assert "<p>7777777</p>" in verdict["evidence"][0]["details"]
    assert sender.sent[-2:] == ["hi", "{{7*'7'}}"]


def test_portswigger_sheet_does_not_carry_the_solve_step():
    from app.services.ssti_lab_sheet import PORTSWIGGER_LABS

    blob = " ".join(lab.payload for lab in PORTSWIGGER_LABS).lower()
    assert "morale" not in blob
    assert "execute" not in blob
    assert "secret_key" not in blob
    assert "debug" not in blob


def test_a_valid_model_choice_is_not_replaced_by_the_lab_rule():
    sender = FakeSender({})
    model = FakeModel("smarty_multiply")
    client = TestClient(
        create_app(ssti_active_service=SstiActiveService(model, sender=sender))
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": transaction(
                "http://127.0.0.1:9002/ssti/jinja?message=hi",
                "<html><body><p>hi</p><!-- engine:Jinja2 --></body></html>",
            )
        },
    )
    plan = planned.json()
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": plan["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    assert sender.sent[0] == "{{7*7}}"
    assert any(
        item["policy_result"] == "rejected" and item["source"] == "qwen"
        for item in started.json()["decision_trace"]
    )


def test_academy_message_request_uses_the_erb_probe():
    sender = FakeSender({"<%= 7*7 %>": "<html><body><p>49</p></body></html>"})
    model = FakeModel("erb_multiply")
    client = TestClient(
        create_app(ssti_active_service=SstiActiveService(model, sender=sender))
    )
    page = "Unfortunately this product is out of stock"
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                transaction(
                    "https://lab.example/?message=Unfortunately%20this%20product%20is%20out%20of%20stock",
                    page,
                )
            )
        },
    )
    assert planned.status_code == 200, planned.text
    plan = planned.json()
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": plan["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    run = started.json()
    assert sender.sent == ["<%= 7*7 %>"]
    assert "allowed_ids:" in model.prompts[0]
    assert run["model_decisions_used"] == 1
    assert run["model_decisions_total"] == 1
    assert run["result"]["ssti_family"] == "ERB"
    assert run["result"]["final_classification"] == "template_evaluated"


def test_confirm_treats_a_price_ending_in_49_as_noise():
    stock = "Unfortunately this product is out of stock"
    sender = FakeSender(
        {
            stock: f"<div>{stock}</div><p>$49.00</p><p>$91.49</p>",
            "<%= 7*7 %>": (
                "<section class='ecoms-pageheader'>"
                "<img src='/resources/images/shop.svg'></section>"
                "<div>49\n</div>"
                "<section class='container-list-tiles'>"
                "<h3>Sprout More Brain Power</h3><p>$49.00</p><p>$91.49</p></section>"
            ),
        }
    )
    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(
                FakeModel("erb_multiply"), sender=sender
            )
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                transaction(
                    "https://lab.example/?message=Unfortunately%20this%20product%20is%20out%20of%20stock",
                    f"<div>{stock}</div><p>$91.49</p>",
                )
            )
        },
    )
    plan = planned.json()
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": plan["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    confirmed = client.post(
        f"/api/v1/ssti/active/runs/{started.json()['run_id']}/confirm"
    )
    assert confirmed.status_code == 200, confirmed.text
    verdict = confirmed.json()
    assert verdict["verdict"] == "confirmed_ssti"
    assert verdict["evidence"][0]["summary"] == "Attack page contains 49."
    details = verdict["evidence"][0]["details"]
    assert "ecoms-pageheader" in details
    assert "<div>49</div>" in details
    assert "container-list-tiles" not in details


def test_rendered_excerpt_keeps_markup_around_a_loose_result():
    page = (
        "<section class='maincontainer'>"
        + ("<p>catalog</p>" * 40)
        + "<img src='/resources/images/shop.svg'>49"
        + "</section>"
    )
    excerpt = _rendered_excerpt(page, "49")
    assert "shop.svg" in excerpt
    assert "49" in excerpt
    assert excerpt.count("catalog") < 12
    assert len(excerpt) < 400


def test_academy_author_display_reloads_the_comment_page():
    sender = FakeSender({})
    seen: list[str] = []

    def fetch(url: str, headers: dict[str, str]) -> str:
        seen.append(url)
        assert headers["Cookie"] == "session=abc"
        attack = bool(sender.sent) and sender.sent[-1] == "user.name}}{{7*7}}"
        if "postId=2" in url and attack:
            return "<p>Peter Wiener49</p>"
        return "<p>Peter Wiener</p>"

    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(
                FakeModel("tornado_breakout"),
                sender=sender,
                page_fetcher=fetch,
            )
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                form_transaction(
                    "https://lab.example/my-account/change-blog-post-author-display",
                    "blog-post-author-display=user.name&csrf=token",
                    "<html>account</html>",
                )
            )
        },
    )
    assert planned.status_code == 200, planned.text
    plan = planned.json()
    chosen = next(
        item
        for item in plan["candidates"]
        if item["name"] == "blog-post-author-display"
    )
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": chosen["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    run = started.json()
    assert sender.sent == ["user.name}}{{7*7}}"]
    assert seen[0].endswith("/post?postId=1")
    assert seen[1].endswith("/post?postId=2")
    assert run["model_decisions_used"] == 1
    assert run["model_decisions_total"] == 1
    assert run["request_budget_used"] == 1
    assert run["request_budget_total"] == 3
    assert run["result"]["ssti_family"] == "Tornado"
    assert run["result"]["final_classification"] == "template_evaluated"
    assert (
        "Note: Stored output was not validated as input."
        in run["result"]["explanation"]
    )
    confirmed = client.post(f"/api/v1/ssti/active/runs/{run['run_id']}/confirm")
    assert confirmed.status_code == 200, confirmed.text
    verdict = confirmed.json()
    assert verdict["verdict"] == "confirmed_ssti"
    assert "<p>Peter Wiener49</p>" in verdict["evidence"][0]["details"]


def test_tornado_reads_a_comment_link_from_the_account_page():
    sender = FakeSender({"user.name}}{{7*7}}": "<a href='/post?postId=6'>mine</a>"})
    seen: list[str] = []

    def fetch(url: str, headers: dict[str, str]) -> str:
        seen.append(url)
        attack = bool(sender.sent) and sender.sent[-1] == "user.name}}{{7*7}}"
        if "postId=6" in url and attack:
            return "<p>Peter Wiener49</p>"
        return "<p>Peter Wiener</p>"

    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(
                FakeModel("tornado_breakout"),
                sender=sender,
                page_fetcher=fetch,
            )
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                form_transaction(
                    "https://lab.example/my-account/change-blog-post-author-display",
                    "blog-post-author-display=user.name&csrf=token",
                    "<html>account</html>",
                )
            )
        },
    )
    plan = planned.json()
    chosen = next(
        item
        for item in plan["candidates"]
        if item["name"] == "blog-post-author-display"
    )
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": chosen["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    assert seen[-1].endswith("/post?postId=6")
    assert len(seen) == 5
    assert started.json()["result"]["final_classification"] == "template_evaluated"
    assert started.json()["request_budget_used"] == 1


def test_tornado_without_a_rendered_comment_asks_for_one():
    sender = FakeSender({})

    def fetch(url: str, headers: dict[str, str]) -> str:
        return "<p>Peter Wiener</p>"

    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(
                FakeModel("tornado_breakout"),
                sender=sender,
                page_fetcher=fetch,
            )
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                form_transaction(
                    "https://lab.example/my-account/change-blog-post-author-display",
                    "blog-post-author-display=user.name&csrf=token",
                    "<html>account</html>",
                )
            )
        },
    )
    plan = planned.json()
    chosen = next(
        item
        for item in plan["candidates"]
        if item["name"] == "blog-post-author-display"
    )
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": chosen["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    explanation = started.json()["result"]["explanation"]
    assert "Comment on a post, then run again." in explanation
    assert explanation.startswith("Input blog-post-author-display")
    assert "Note: Stored output was not validated as input." in explanation


def test_django_template_editor_does_not_request_the_secret():
    sender = FakeSender({})
    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(
                FakeModel(["polyglot", "django_widthratio"]), sender=sender
            )
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                form_transaction(
                    "https://lab.example/product/template?productId=1",
                    "csrf=token&template={{product.name}}",
                    "<html>Django template error</html>",
                )
            )
        },
    )
    assert planned.status_code == 200, planned.text
    plan = planned.json()
    chosen = next(item for item in plan["candidates"] if item["name"] == "template")
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": chosen["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    run = started.json()
    assert sender.sent == [POLYGLOT, "{% widthratio 7 1 7 %}"]
    assert "secret" not in " ".join(sender.sent).lower()
    assert "debug" not in " ".join(sender.sent).lower()
    assert run["model_decisions_used"] == 2
    assert run["model_decisions_total"] == 2
    assert run["result"]["observation_confidence"] == 0.8
    assert run["result"]["ssti_family"] == "Django"
    assert "secret_not_requested" in run["result"]["limitations"]


def test_django_widthratio_confirms_when_it_renders_49():
    payload = "{% widthratio 7 1 7 %}"
    sender = FakeSender({payload: "<p>49</p>"})
    client = TestClient(
        create_app(
            ssti_active_service=SstiActiveService(
                FakeModel("django_widthratio"), sender=sender
            )
        )
    )
    planned = client.post(
        "/api/v1/ssti/active/plan",
        json={
            "transaction": without_engine_header(
                form_transaction(
                    "https://lab.example/product/template?productId=1",
                    "csrf=token&template={{product.name}}",
                    "<html>Django template error</html>",
                )
            )
        },
    )
    plan = planned.json()
    chosen = next(item for item in plan["candidates"] if item["name"] == "template")
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": chosen["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    run = started.json()
    assert sender.sent == [payload]
    assert run["result"]["final_classification"] == "template_evaluated"
    assert run["result"]["ssti_family"] == "Django"
    confirmed = client.post(f"/api/v1/ssti/active/runs/{run['run_id']}/confirm")
    assert confirmed.json()["verdict"] == "confirmed_ssti"
    assert "<p>49</p>" in confirmed.json()["evidence"][0]["details"]


def test_engine_hint_suggests_ssti_before_reflected_xss():
    result = BugBoundaryService().triage(
        BugTriageRequest.model_validate(
            transaction(
                "http://127.0.0.1:9002/ssti/jinja?message=hi",
                "<html><body><p>hi</p><!-- engine:Jinja2 --></body></html>",
            )
        ),
        "rule",
    )
    assert result.bug_boundary.suggested_family == "ssti"
    assert any(item.technology == "Jinja2" for item in result.technologies)
    assert any(item.technology == "Flask" for item in result.technologies)


def _start(client: TestClient, payload: dict) -> tuple[dict, dict]:
    planned = client.post("/api/v1/ssti/active/plan", json={"transaction": payload})
    assert planned.status_code == 200, planned.text
    plan = planned.json()
    started = client.post(
        "/api/v1/ssti/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": plan["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert started.status_code == 200, started.text
    return plan, started.json()


def test_unknown_target_opens_bypass_after_two_reflected_probes():
    sender = FakeSender({})
    model = FakeModel(["dollar_multiply", "erb_multiply"])
    client = TestClient(
        create_app(ssti_active_service=SstiActiveService(model, sender=sender))
    )
    _plan, run = _start(
        client,
        without_engine_header(
            transaction("https://lab.example/?message=hi", "<html><p>hi</p></html>")
        ),
    )
    assert sender.sent == ["${7*7}", "<%= 7*7 %>"]
    assert run["result"]["observation_confidence"] == 0.55
    assert any(
        item["proposed_action"] == "REQUEST_BYPASS"
        and item["policy_result"] == "accepted"
        for item in run["decision_trace"]
    )
    bypassed = client.post(f"/api/v1/ssti/active/runs/{run['run_id']}/bypass")
    assert bypassed.status_code == 200, bypassed.text
    body = bypassed.json()
    assert body["result"]["final_classification"] == "reflected_not_evaluated"
    assert "REQUEST_BYPASS" not in [
        item["proposed_action"]
        for item in body["decision_trace"]
        if item["policy_result"] == "accepted"
    ]


def test_a_probe_response_that_names_freemarker_narrows_the_next_choice():
    sender = FakeSender({POLYGLOT: "<html>FreeMarker error</html>"})
    model = FakeModel("polyglot")
    client = TestClient(
        create_app(ssti_active_service=SstiActiveService(model, sender=sender))
    )
    _plan, run = _start(
        client,
        without_engine_header(
            transaction(
                "https://lab.example/product/template?productId=1",
                "<html><p>template</p></html>",
            )
        ),
    )
    assert sender.sent[0] == POLYGLOT
    assert sender.sent[1] == "${7*7}"
    assert run["result"]["observation_confidence"] == 0.8
    assert not any(
        item["proposed_action"] == "REQUEST_BYPASS"
        and item["policy_result"] == "accepted"
        for item in run["decision_trace"]
    )

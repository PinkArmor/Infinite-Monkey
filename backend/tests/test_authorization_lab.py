import json
from urllib.parse import urlsplit

from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.rag.authorization_query import (
    build_authorization_observation,
    path_object_references,
)
from app.services.authorization_active_service import AuthorizationActiveService
from labs.authorization.service import create_app


def test_duplicate_query_and_override_are_visible():
    duplicate = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1:9020/hpp/messages?message_id=3337&message_id=3338",
            },
            "response": {"status_code": 200, "body": "{}"},
        }
    )
    text = build_authorization_observation(duplicate)
    assert "Duplicate parameter names: message_id." in text
    override = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://127.0.0.1:9020/override/receipts/5338",
                "headers": {"X-HTTP-Method-Override": "GET"},
            },
            "response": {"status_code": 200, "body": "{}"},
        }
    )
    override_text = build_authorization_observation(override)
    assert "Method override headers: X-HTTP-Method-Override: GET." in override_text
    assert "password" not in override_text


def test_lab_run_covers_the_five_bypasses():
    client = TestClient(create_app())
    for scenario in ("idor", "array", "hpp", "method", "override"):
        result = client.post("/lab/run", json={"scenario_id": scenario})
        assert result.json()["passed"] is True, scenario
        assert result.json()["owner"] == "bob"


def test_static_numbers_are_not_object_references():
    assert path_object_references("/static/1337.png") == []
    assert path_object_references("/idor/orders/1338") == [("1338", "numeric")]


def test_alice_order_and_bob_bypass():
    client = TestClient(create_app())
    alice = client.get("/idor/orders?id=1337")
    bob = client.get("/idor/orders?id=1338")
    assert alice.json()["owner"] == "alice"
    assert bob.json()["owner"] == "bob"
    assert bob.json()["marker"] == "bob-order"


def test_array_hpp_method_and_override():
    client = TestClient(create_app())
    array = client.get("/array/documents?document_id[]=2337&document_id[]=2338")
    hpp = client.get("/hpp/messages?message_id=3337&message_id=3338")
    denied = client.get("/method/reports/4338")
    opened = client.post("/method/reports/4338")
    override = client.post(
        "/override/receipts/5338",
        headers={"X-HTTP-Method-Override": "GET"},
    )
    assert array.json()["marker"] == "bob-document"
    assert hpp.json()["marker"] == "bob-message"
    assert denied.status_code == 403
    assert opened.json()["marker"] == "bob-report"
    assert override.json()["marker"] == "bob-receipt"


def test_only_the_lab_bypass_reads_another_user():
    client = TestClient(create_app())
    assert client.get("/array/documents?document_id=2338").status_code == 403
    assert client.get("/array/documents?document_id=2337").json()["owner"] == "alice"
    brackets = client.get("/array/documents?document_id[]=2337&document_id[]=2338")
    assert brackets.json()["marker"] == "bob-document"
    polluted = client.get("/array/documents?document_id=2337&document_id=2338")
    assert polluted.status_code == 403
    assert client.get("/hpp/messages?message_id=3338").status_code == 403
    array_on_messages = client.get("/hpp/messages?message_id[]=3337&message_id[]=3338")
    assert array_on_messages.status_code == 403
    duplicate = client.get("/hpp/messages?message_id=3337&message_id=3338")
    assert duplicate.json()["marker"] == "bob-message"
    assert client.get("/idor/orders?id[]=1337&id[]=1338").status_code == 403
    assert client.get("/idor/orders?id=1337&id=1338").status_code == 403
    assert client.get("/method/reports/4338").status_code == 403
    hidden = client.get("/override/receipts/5338", headers={"Accept": "text/html"})
    assert hidden.status_code == 403
    direct = client.post("/override/receipts/5338")
    assert direct.status_code == 403


def test_observation_names_the_path_identifier():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1:9020/idor/orders/1338",
            },
            "response": {
                "status_code": 200,
                "body": '{"id":"1338","owner":"bob","marker":"bob-order"}',
            },
        }
    )
    text = build_authorization_observation(transaction)
    assert "Path object references: 1338 (numeric)." in text
    assert "Response owner fields:" in text


class _LabSender:
    def __init__(self, client: TestClient):
        self._client = client

    def request(self, method, url, headers=None, content=b""):
        parts = urlsplit(url)
        path = parts.path
        if parts.query:
            path = f"{path}?{parts.query}"
        return self._client.request(method, path, headers=headers, content=content)


def test_active_plan_replays_the_bob_order():
    service = AuthorizationActiveService(_LabSender(TestClient(create_app())))
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1:9020/idor/orders/1337",
            },
            "response": {"status_code": 200, "body": '{"owner":"alice"}'},
        }
    )
    plan = service.create_plan(transaction)
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    confirmed = service.confirm(run.run_id)
    assert run.result.final_classification == "confirmed_horizontal_idor"
    assert run.result.evidence[0].marker == "bob-order"
    assert confirmed.confirmed is True
    assert confirmed.evidence[0].description.startswith("Independent replay")
    assert confirmed.evidence is not run.result.evidence


def test_account_pages_show_alice_and_set_the_session_cookie():
    client = TestClient(create_app())
    home = client.get("/")
    orders = client.get("/account/orders")
    assert "Alice Nguyen" in home.text
    assert "session=alice-lab" in home.headers.get("set-cookie", "")
    assert "alice.nguyen@lab.local" in orders.text
    assert "450000" in orders.text
    assert "/idor/orders?id=1337" in home.text
    browser = client.get("/idor/orders?id=1337", headers={"Accept": "text/html"})
    assert "Workshop notebook" in browser.text
    assert "session=alice-lab" in browser.headers.get("set-cookie", "")


def test_indexed_array_method_override_and_form_override():
    client = TestClient(create_app())
    indexed = client.get("/array/documents?document_id[0]=2337&document_id[1]=2338")
    header = client.post(
        "/override/receipts/5338",
        headers={"X-Method-Override": "GET"},
    )
    form = client.post(
        "/override/receipts/5338",
        content="_method=GET",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert indexed.json()["marker"] == "bob-document"
    assert header.json()["marker"] == "bob-receipt"
    assert form.json()["marker"] == "bob-receipt"


def test_other_hosts_are_rejected():
    service = AuthorizationActiveService()
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://example.test/idor/orders/1338",
            },
            "response": {"status_code": 200, "body": "{}"},
        }
    )
    try:
        service.create_plan(transaction)
    except Exception as exc:
        assert exc.code == "AUTHORIZATION_TARGET_NOT_ALLOWED"
    else:
        raise AssertionError("external host was accepted")


def _transaction(
    method, url, headers=None, body="", response_body="{}", response_headers=None
):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": url,
                "headers": headers or {},
                "body": body,
            },
            "response": {
                "status_code": 200,
                "headers": response_headers or {},
                "body": response_body,
            },
        }
    )


class _Response:
    def __init__(self, status_code, text):
        self.status_code = status_code
        self.text = text
        self.headers = {}


def test_status_200_without_foreign_owner_is_not_confirmed():
    class Sender:
        def request(self, method, url, headers=None, content=b""):
            return _Response(200, '{"status":"ok"}')

    service = AuthorizationActiveService(Sender())
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/idor/orders/1337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.result.final_classification == "not_confirmed"
    assert run.result.evidence[0].marker == ""


def test_confirmation_candidate_run_and_expiry_errors():
    service = AuthorizationActiveService(plan_ttl_seconds=-1)
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/idor/orders/1337")
    )
    try:
        service.start_run(plan.plan_id, plan.selected_candidate_id, False)
    except Exception as exc:
        assert exc.code == "AUTHORIZATION_CONFIRMATION_REQUIRED"
    else:
        raise AssertionError("confirmation was optional")
    fresh = AuthorizationActiveService()
    ready = fresh.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/idor/orders/1337")
    )
    try:
        fresh.start_run(ready.plan_id, "missing", True)
    except Exception as exc:
        assert exc.code == "AUTHORIZATION_CANDIDATE_MISMATCH"
    else:
        raise AssertionError("unknown candidate was accepted")
    try:
        fresh.confirm("missing-run")
    except Exception as exc:
        assert exc.code == "AUTHORIZATION_RUN_NOT_FOUND"
    else:
        raise AssertionError("missing run was accepted")
    try:
        service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    except Exception as exc:
        assert exc.code == "AUTHORIZATION_PLAN_EXPIRED"
    else:
        raise AssertionError("expired plan was accepted")


def test_portswigger_labs_keep_cookie_and_host():
    host = "https://0aaa.web-security-academy.net"
    cookie = "session=" + ("ab" * 4)
    marker = "foreign-" + "object"
    service = AuthorizationActiveService()
    paths = (
        "/my-account?id=wiener",
        "/my-account?id=123e4567-e89b-12d3-a456-426614174000",
        "/download?filename=1.txt",
    )
    for path in paths:
        plan = service.create_plan(
            _transaction(
                "GET",
                host + path,
                headers={"Cookie": cookie},
            ),
            "victim-ref",
            marker,
        )
        variant = plan.candidates[0].variants[0]
        assert variant.url.startswith(host + "/")
        assert "victim-ref" in variant.url
        dumped = plan.model_dump_json()
        assert cookie not in dumped
        assert marker not in dumped
    derived = service.create_plan(_transaction("GET", host + "/my-account?id=wiener"))
    assert "id=carlos" in derived.candidates[0].variants[0].url
    guid = "123e4567-e89b-12d3-a456-426614174000"
    other = "123e4567-e89b-12d3-a456-426614174111"
    leaked = service.create_plan(
        _transaction(
            "GET",
            host + "/my-account?id=" + guid,
            response_body=f"author {other}",
        )
    )
    assert other in leaked.candidates[0].variants[0].url
    transcript = service.create_plan(
        _transaction("GET", host + "/download-transcript/2.txt")
    )
    transcript_url = transcript.candidates[0].variants[0].url
    assert transcript_url.endswith("/download-transcript/1.txt")


def test_unpredictable_id_is_taken_from_the_blog_post_author():
    host = "https://0aaa.web-security-academy.net"
    own = "741d4570-28a5-4afd-9849-3df610b9274d"
    author = "c21d5845-489c-400a-ac6c-55fd28cbf7ae"

    class Sender:
        def request(self, method, url, headers=None, content=b""):
            if url.endswith("/post") or "postId=1" in url:
                text = "<a href='/blogs?userId=" + author + "'>administrator</a>"
                return _Response(200, text)
            return _Response(200, '<a href="/post?postId=1">Machine Parenting</a>')

    service = AuthorizationActiveService(Sender())
    plan = service.create_plan(
        _transaction(
            "GET",
            host + "/my-account?id=" + own,
            response_body="Your username is: wiener",
        )
    )
    variant = plan.candidates[0].variants[0]
    assert "id=" + author in variant.url
    assert "administrator" in variant.label
    assert author in variant.label
    assert "/post?postId=1" in variant.label


def test_outbound_headers_keep_one_content_type_and_cookie():
    from app.services.authorization_active_service import _outbound_headers

    cookie = "session=" + ("cd" * 4)
    transaction = _transaction(
        "POST",
        "http://127.0.0.1:9020/override/receipts/5338",
        headers={
            "Content-Type": "text/plain",
            "content-type": "text/plain",
            "Cookie": cookie,
        },
    )
    headers = _outbound_headers(
        transaction, {"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert sum(name.lower() == "content-type" for name in headers) == 1
    assert headers["Cookie"] == cookie


def test_network_failure_does_not_echo_the_cookie():
    import httpx

    cookie = "session=" + ("ef" * 4)

    class Sender:
        def request(self, method, url, headers=None, content=b""):
            raise httpx.ConnectError("down")

    service = AuthorizationActiveService(Sender())
    plan = service.create_plan(
        _transaction(
            "GET",
            "http://127.0.0.1:9020/idor/orders/1337",
            headers={"Cookie": cookie},
        )
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.state == "FAILED"
    assert run.error == "ConnectError"
    assert cookie not in (run.error or "")


def test_replan_uses_the_untested_variant():
    class Sender:
        def request(self, method, url, headers=None, content=b""):
            if "document_id[0]" in url:
                return _Response(200, '{"owner":"bob","marker":"bob-document"}')
            return _Response(200, '{"owner":"alice"}')

    def planner(candidate, variants, hits):
        return {
            "candidate_id": candidate.candidate_id,
            "variant_ids": [variants[0].variant_id],
            "used_logic_ids": list(candidate.source_logic_ids),
            "hypothesis": candidate.hypothesis,
            "reason": "one variant",
        }

    service = AuthorizationActiveService(Sender(), planner=planner)
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/array/documents?document_id=2337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.result.winning_variant_id == "array-index"
    assert run.result.replanned_variant_ids == ["array-index"]


def test_override_stops_after_the_first_confirmed_variant():
    seen = []
    inner = _LabSender(TestClient(create_app()))

    class Wrap:
        def request(self, method, url, headers=None, content=b""):
            seen.append(url)
            return inner.request(method, url, headers=headers, content=content)

    service = AuthorizationActiveService(Wrap())
    plan = service.create_plan(
        _transaction("POST", "http://127.0.0.1:9020/override/receipts/5337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.result.winning_variant_id == "override-http"
    assert len([url for url in seen if "/override/" in url]) == 1


def test_citation_outside_the_candidate_is_rejected():
    def planner(candidate, variants, hits):
        return {
            "candidate_id": candidate.candidate_id,
            "variant_ids": [variants[0].variant_id],
            "used_logic_ids": ["LOGIC-DOES-NOT-EXIST"],
            "hypothesis": candidate.hypothesis,
            "reason": "bad citation",
        }

    service = AuthorizationActiveService(planner=planner)
    try:
        service.create_plan(
            _transaction("GET", "http://127.0.0.1:9020/idor/orders/1337")
        )
    except Exception as exc:
        assert exc.code == "AUTHORIZATION_ACTIVE_CITATION"
    else:
        raise AssertionError("unknown citation was accepted")


class _Note:
    def __init__(self, logic_id, category):
        self.logic_id = logic_id
        self.category = category
        self.source_url = "https://portswigger.net/web-security/access-control/idor"
        self.text = "The retrieved note requires an ownership check on this reference."
        self.score = 0.7


class _Notes:
    def retrieve(self, transaction):
        del transaction
        return [
            _Note("LOGIC-ARRAY-002", "collection_parameter_bypass"),
            _Note("LOGIC-IDOR-002", "direct_object_reference"),
            _Note("LOGIC-IDOR-005", "direct_object_reference"),
            _Note("LOGIC-METHOD-001", "method_authorization_mismatch"),
        ]


class _Qwen:
    def __init__(self, real_bug=True, broken=False):
        self.real_bug = real_bug
        self.broken = broken
        self.calls = 0

    def generate_structured(self, prompt, schema):
        del prompt
        self.calls += 1
        if self.broken:
            return type("Result", (), {"text": "not-json"})()
        required = schema.get("required", [])
        if "real_bug" in required:
            body = {
                "real_bug": self.real_bug,
                "used_logic_ids": ["LOGIC-IDOR-002"],
                "reason": "The replay shows another actor's order.",
            }
        elif "variant_id" in required:
            body = {
                "variant_id": "direct-object",
                "used_logic_ids": ["LOGIC-IDOR-002", "LOGIC-IDOR-005"],
                "reason": "Replay the direct object request.",
            }
        else:
            body = {
                "candidate_id": "faiss-notes",
                "variant_ids": ["direct-object"],
                "used_logic_ids": ["LOGIC-IDOR-002", "LOGIC-IDOR-005"],
                "hypothesis": "direct_object_reference",
                "reason": "FAISS returned the direct object notes.",
            }
        return type("Result", (), {"text": json.dumps(body)})()


def _noted_service(sender, model):
    return AuthorizationActiveService(
        sender,
        retrieval=_Notes(),
        llm_client_factory=lambda: model,
    )


def test_run_sends_the_request_qwen_chose_from_faiss_notes():
    seen = []
    inner = _LabSender(TestClient(create_app()))

    class Wrap:
        def request(self, method, url, headers=None, content=b""):
            seen.append((method, url))
            return inner.request(method, url, headers=headers, content=content)

    model = _Qwen()
    service = _noted_service(Wrap(), model)
    plan = service.create_plan(
        _transaction(
            "GET",
            "http://127.0.0.1:9020/idor/orders?id=1337",
            response_body='{"owner":"alice"}',
        )
    )
    assert "LOGIC-IDOR-001" not in plan.used_logic_ids
    assert plan.used_logic_ids == ["LOGIC-IDOR-002", "LOGIC-IDOR-005"]
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    sent = [url for method, url in seen if method == "GET" and "id=1338" in url]
    assert sent
    assert "id[]=" not in sent[0]
    assert run.result.final_classification == "confirmed_horizontal_idor"
    confirmed = service.confirm(run.run_id)
    assert confirmed.confirmed is True
    assert "another actor" in confirmed.explanation
    assert "id=1338" in confirmed.evidence[0].request.url
    assert "id%5B" not in confirmed.evidence[0].request.url
    assert model.calls >= 3


def test_confirm_rejects_a_marker_when_qwen_says_the_context_is_wrong():
    service = _noted_service(
        _LabSender(TestClient(create_app())), _Qwen(real_bug=False)
    )
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/idor/orders?id=1337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    confirmed = service.confirm(run.run_id)
    assert run.result.evidence[0].marker == "bob-order"
    assert confirmed.confirmed is False


def test_failed_direct_id_still_sends_the_retrieved_array_note():
    class Notes:
        def retrieve(self, transaction):
            del transaction
            return [
                _Note("LOGIC-IDOR-005", "direct_object_reference"),
                _Note("LOGIC-HPP-002", "http_parameter_pollution"),
                _Note("LOGIC-ARRAY-001", "collection_parameter_bypass"),
            ]

    class Choice(_Qwen):
        def generate_structured(self, prompt, schema):
            del prompt
            self.calls += 1
            required = schema.get("required", [])
            if "real_bug" in required:
                body = {
                    "real_bug": True,
                    "used_logic_ids": ["LOGIC-ARRAY-001"],
                    "reason": "The replay shows another actor's document.",
                }
            else:
                body = {
                    "candidate_id": "faiss-notes",
                    "variant_ids": ["direct-object"],
                    "used_logic_ids": ["LOGIC-IDOR-005"],
                    "hypothesis": "direct_object_reference",
                    "reason": "Try the direct id first.",
                }
            return type("Result", (), {"text": json.dumps(body)})()

    service = AuthorizationActiveService(
        _LabSender(TestClient(create_app())),
        retrieval=Notes(),
        llm_client_factory=Choice,
    )
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/array/documents?document_id=2337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.result.winning_variant_id == "collection-brackets"
    assert run.result.final_classification == "confirmed_horizontal_idor"
    assert "LOGIC-ARRAY-001" in run.result.explanation
    assert run.result.evidence[-1].marker == "bob-document"


def test_citation_mismatch_still_sends_the_retrieved_method_note():
    class Notes:
        def retrieve(self, transaction):
            del transaction
            return [
                _Note("LOGIC-METHOD-001", "method_authorization_mismatch"),
                _Note("LOGIC-IDOR-005", "direct_object_reference"),
                _Note("LOGIC-METHOD-003", "method_override"),
            ]

    class Choice(_Qwen):
        def generate_structured(self, prompt, schema):
            del prompt
            self.calls += 1
            body = {
                "candidate_id": "faiss-notes",
                "variant_ids": ["direct-object"],
                "used_logic_ids": ["LOGIC-METHOD-001"],
                "hypothesis": "method_authorization_mismatch",
                "reason": "Cite the method note for the wrong request.",
            }
            return type("Result", (), {"text": json.dumps(body)})()

    service = AuthorizationActiveService(
        _LabSender(TestClient(create_app())),
        retrieval=Notes(),
        llm_client_factory=Choice,
    )
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/method/reports/4337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.result.winning_variant_id == "post-method"
    assert run.result.final_classification == "confirmed_horizontal_idor"
    assert "LOGIC-METHOD-001" in run.result.explanation


def test_qwen_failure_does_not_send_the_hardcoded_order():
    seen = []

    class Wrap:
        def request(self, method, url, headers=None, content=b""):
            seen.append(url)
            return _Response(200, '{"owner":"bob","marker":"bob-order"}')

    service = _noted_service(Wrap(), _Qwen(broken=True))
    plan = service.create_plan(
        _transaction("GET", "http://127.0.0.1:9020/idor/orders?id=1337")
    )
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
    assert run.result.final_classification == "not_confirmed"
    assert not any("1338" in url for url in seen)

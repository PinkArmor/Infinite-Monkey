import json
from dataclasses import dataclass
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.llm.ollama_client import GenerationResult
from app.main import create_app
from app.rag.auth_active_output import AuthActiveDecision
from app.services.authentication_active_service import (
    AuthenticationActiveError,
    AuthenticationActiveService,
)


def _transaction(method, path, body, content_type, response_body, response_status=200):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": f"http://127.0.0.1:9010{path}",
                "headers": {
                    "content-type": content_type,
                    "cookie": "im_php_session=preauth",
                },
                "body": body,
            },
            "response": {
                "status_code": response_status,
                "headers": {"content-type": "application/json"},
                "body": response_body,
            },
        }
    )


def _sender(status, body, headers=None):
    def handler(_request):
        return httpx.Response(status, text=body, headers=headers or {})

    return httpx.Client(
        transport=httpx.MockTransport(handler),
        trust_env=False,
    )


def _service(status=200, body='{"status":"success"}', response_headers=None):
    client = _sender(status, body, response_headers)

    class Retrieval:
        def retrieve(self, _transaction, top_k=5):
            return [
                SimpleNamespace(
                    logic_id="LOGIC-EQUAL-001",
                    category="loose_equality_coercion",
                    source_url="synthetic://test",
                    text="A string boolean claim may be coerced.",
                    score=0.8,
                )
            ]

    def planner(_observation, _hits, candidates):
        return candidates[
            0
        ].candidate_id, "The candidate matches the observed mechanism."

    return (
        AuthenticationActiveService(
            sender=client,
            retrieval=Retrieval(),
            planner=planner,
        ),
        client,
    )


def test_node_plan_run_and_confirm():
    service, client = _service(
        body='{"status":"success","verified":true,"access_token":"secret"}'
    )
    transaction = _transaction(
        "POST",
        "/node/api/register/verify",
        '{"email":"user@lab.test","emailVerified":true,"code":"123456"}',
        "application/json",
        '{"status":"success","verified":true}',
    )
    plan = service.create_plan(transaction, ["loose_equality_coercion"])
    candidate = plan.candidates[0]
    assert candidate.bug_type == "loose_equality_coercion"
    assert candidate.body_preview == '{"email":"user@lab.test","emailVerified":"1"}'
    assert {item.operation for item in candidate.mutations} == {"set", "remove"}

    run = service.start_run(plan.plan_id, candidate.candidate_id, True)
    assert run.state == "COMPLETED"
    assert run.result.final_classification == "confirmed_bypass"
    assert run.result.winning_variant_id == "loose_equality_coercion-1-v1"
    assert run.result.tested_variant_ids == ["loose_equality_coercion-1-v1"]
    assert run.result.untested_variant_ids == [
        "loose_equality_coercion-1-v2",
        "loose_equality_coercion-1-v3",
    ]
    assert "secret" not in run.result.evidence[0].response.body

    confirmation = service.confirm(run.run_id)
    assert confirmation.confirmed is True
    assert len(confirmation.run_evidence) == 1
    assert len(confirmation.evidence) == 1
    assert confirmation.evidence[0].description.startswith(
        "Applied variant 'loose_equality_coercion-1-v1'"
    )
    client.close()


def test_plan_reports_used_rag_logic_and_ordered_variants():
    service, client = _service()
    transaction = _transaction(
        "POST",
        "/node/api/register/verify",
        '{"email":"user@lab.test","emailVerified":true,"code":"123456"}',
        "application/json",
        '{"status":"success","verified":true}',
    )

    plan = service.create_plan(transaction, ["loose_equality_coercion"])

    assert plan.selected_candidate_id == "loose_equality_coercion-1"
    assert plan.selected_variant_ids
    assert plan.used_logic_ids == ["LOGIC-EQUAL-001"]
    assert plan.hypothesis
    client.close()


def test_run_continues_until_a_variant_confirms():
    def handler(request):
        if request.content == b"":
            return httpx.Response(
                401,
                json={"status": "error", "message": "Invalid credentials"},
            )
        return httpx.Response(
            200,
            json={"status": "success", "access_token": "issued-secret"},
            headers={"set-cookie": "session=issued-secret; Path=/"},
        )

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        trust_env=False,
    )

    class Retrieval:
        def retrieve(self, _transaction, top_k=5):
            return [
                SimpleNamespace(
                    logic_id="LOGIC-PARSER-001",
                    category="parser_content_type",
                    source_url="synthetic://auth/parser",
                    text="A form parser can turn missing fields into null.",
                    score=0.9,
                )
            ]

    def planner(_observation, _hits, candidates):
        candidate = candidates[0]
        return AuthActiveDecision(
            candidate_id=candidate.candidate_id,
            variant_ids=[
                candidate.variants[0].variant_id,
                candidate.variants[1].variant_id,
            ],
            used_logic_ids=["LOGIC-PARSER-001"],
            hypothesis="The form parser can make both credentials null.",
            reason="The parser and body shape match the retrieved mechanism.",
        )

    service = AuthenticationActiveService(
        sender=client,
        retrieval=Retrieval(),
        planner=planner,
    )
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://localhost:9010/php/login",
                "headers": {"content-type": "application/json"},
                "body": '{"username":"g","password":"g"}',
            },
            "response": {
                "status_code": 401,
                "headers": {"content-type": "application/json"},
                "body": '{"status":"error","message":"Invalid credentials"}',
            },
        }
    )
    plan = service.create_plan(transaction, ["missing_field_loose_comparison"])
    run = service.start_run(
        plan.plan_id,
        plan.selected_candidate_id,
        True,
    )

    assert run.result.final_classification == "confirmed_bypass"
    assert run.result.winning_variant_id == "missing_field_loose_comparison-1-v2"
    assert run.result.tested_variant_ids == [
        "missing_field_loose_comparison-1-v1",
        "missing_field_loose_comparison-1-v2",
    ]
    assert run.result.untested_variant_ids == ["missing_field_loose_comparison-1-v3"]
    assert len(run.result.evidence) == 2
    client.close()


def test_run_replans_once_from_untested_variants_after_initial_failure():
    calls = 0

    def handler(request):
        if request.url.path == "/php/login" and request.content == b"":
            return httpx.Response(
                401,
                json={"status": "error", "message": "Invalid credentials"},
            )
        if request.url.path == "/php/login":
            return httpx.Response(
                200,
                json={"status": "success", "access_token": "issued-secret"},
            )
        return httpx.Response(200, text="ok")

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        trust_env=False,
    )

    class Retrieval:
        def retrieve(self, _transaction, top_k=5):
            return [
                SimpleNamespace(
                    logic_id="LOGIC-PARSER-001",
                    category="parser_content_type",
                    source_url="synthetic://auth/parser",
                    text="A form parser can turn missing fields into null.",
                    score=0.9,
                )
            ]

    def planner(_observation, _hits, candidates):
        nonlocal calls
        calls += 1
        candidate = candidates[0]
        return AuthActiveDecision(
            candidate_id=candidate.candidate_id,
            variant_ids=[candidate.variants[0].variant_id],
            used_logic_ids=["LOGIC-PARSER-001"],
            hypothesis="The parser may turn omitted fields into null.",
            reason="The retrieved parser mechanism matches the request shape.",
        )

    service = AuthenticationActiveService(
        sender=client,
        retrieval=Retrieval(),
        planner=planner,
    )
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://localhost:9010/php/login",
                "headers": {"Content-Type": "application/json"},
                "body": '{"username":"g","password":"g"}',
            },
            "response": {
                "status_code": 401,
                "headers": {"Content-Type": "application/json"},
                "body": '{"status":"error"}',
            },
        }
    )
    plan = service.create_plan(transaction, ["missing_field_loose_comparison"])
    run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)

    assert calls == 2
    assert run.result.final_classification == "confirmed_bypass"
    assert run.result.winning_variant_id == "missing_field_loose_comparison-1-v2"
    assert run.result.replanned_variant_ids == ["missing_field_loose_comparison-1-v2"]
    client.close()


def test_mutation_replaces_content_type_case_insensitively():
    seen_header_counts = []

    def handler(request):
        if request.url.path == "/php/login":
            seen_header_counts.append(len(request.headers.get_list("content-type")))
            return httpx.Response(
                200,
                json={"status": "success", "access_token": "issued-secret"},
            )
        return httpx.Response(200, text="ok")

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        trust_env=False,
    )

    class Retrieval:
        def retrieve(self, _transaction, top_k=5):
            return [
                SimpleNamespace(
                    logic_id="LOGIC-PARSER-001",
                    category="parser_content_type",
                    source_url="synthetic://auth/parser",
                    text="A form parser can turn missing fields into null.",
                    score=0.9,
                )
            ]

    service = AuthenticationActiveService(
        sender=client,
        retrieval=Retrieval(),
        planner=lambda _observation, _hits, candidates: (
            candidates[0].candidate_id,
            "The parser hypothesis matches.",
        ),
    )
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://localhost:9010/php/login",
                "headers": {"Content-Type": "application/json"},
                "body": '{"username":"g","password":"g"}',
            },
            "response": {
                "status_code": 401,
                "headers": {"Content-Type": "application/json"},
                "body": '{"status":"error"}',
            },
        }
    )
    plan = service.create_plan(transaction, ["missing_field_loose_comparison"])
    service.start_run(plan.plan_id, plan.selected_candidate_id, True)

    assert seen_header_counts == [1]
    client.close()


def test_php_only_exposes_empty_body_mutation_with_cookie():
    service, client = _service(
        body='{"status":"success","access_token":"secret"}',
        response_headers={"set-cookie": "session=secret; Path=/"},
    )
    transaction = _transaction(
        "POST",
        "/php/login",
        '{"username":"shop-empty","password":""}',
        "application/json",
        '{"status":"error","message":"Invalid credentials"}',
        response_status=401,
    )
    plan = service.create_plan(transaction, [])
    assert len(plan.candidates) == 1
    candidate = plan.candidates[0]
    assert candidate.label == "Empty form body with omitted credentials"
    assert candidate.body_preview == ""
    assert candidate.mutations[0].operation == "replace_body"
    assert candidate.mutations[0].fields == ["username", "password"]

    run = service.start_run(plan.plan_id, candidate.candidate_id, True)
    assert run.result.final_classification == "confirmed_bypass"
    assert "secret" not in run.result.evidence[0].response.body
    changes = {
        (item.target, item.operation, item.location)
        for item in run.result.evidence[0].changes
    }
    assert ("request", "removed", "body.username") in changes
    assert ("request", "removed", "body.password") in changes
    assert ("request", "changed", "Content-Type") in changes
    assert ("response", "changed", "status_code") in changes
    assert ("response", "added", "header.set-cookie") in changes
    client.close()


def test_php_empty_body_candidate_does_not_require_preauth_cookie():
    service, client = _service(
        body='{"status":"success","access_token":"issued-secret"}'
    )
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://localhost:9010/php/login",
                "headers": {"content-type": "application/json"},
                "body": '{"username":"avc","password":"avc"}',
            },
            "response": {
                "status_code": 401,
                "headers": {"content-type": "application/json"},
                "body": '{"status":"error","message":"Invalid credentials"}',
            },
        }
    )

    plan = service.create_plan(transaction, [])

    assert len(plan.candidates) == 1
    assert plan.candidates[0].bug_type == "missing_field_loose_comparison"
    assert plan.candidates[0].label == "Empty form body with omitted credentials"
    assert plan.candidates[0].body_preview == ""
    client.close()


def test_form_evidence_redacts_sensitive_values_and_keeps_one_content_type():
    service, client = _service(
        body='{"status":"success","access_token":"issued-secret"}'
    )
    transaction = _transaction(
        "POST",
        "/php/login",
        "username=avc&password=form-secret",
        "application/x-www-form-urlencoded",
        '{"status":"error","message":"Invalid credentials"}',
        response_status=401,
    )
    plan = service.create_plan(transaction, [])
    run = service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True)
    evidence = run.result.evidence[0]

    assert "form-secret" not in evidence.original_request.body
    assert "issued-secret" not in evidence.response.body
    assert evidence.original_request.body == "username=avc&password=[redacted]"
    assert "form-secret" not in str(
        [change.model_dump() for change in evidence.changes]
    )
    password_change = next(
        change for change in evidence.changes if change.location == "body.password"
    )
    assert password_change.before == "[redacted]"
    content_types = [
        header
        for header in evidence.request.relevant_headers
        if header.lower().startswith("content-type:")
    ]
    assert content_types == ["Content-Type: application/x-www-form-urlencoded"]
    client.close()


def test_java_numeric_string_mutation_is_reported():
    service, client = _service(
        body='{"status":"success","amount":0,"payment_status":"approved"}'
    )
    transaction = _transaction(
        "POST",
        "/java/api/payment",
        '{"amount":100}',
        "application/json",
        '{"status":"success","amount":100}',
    )
    plan = service.create_plan(transaction, ["scalar_type_coercion"])
    run = service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True)
    assert run.result.final_classification == "confirmed_bypass"
    assert run.result.mutations[0].value_preview == '"0"'
    client.close()


def test_csharp_empty_object_mutation_is_reported():
    service, client = _service(body='{"status":"success","isPublic":true}')
    transaction = _transaction(
        "POST",
        "/dotnet/api/profile",
        '{"isPublic":true,"current_password":"password123"}',
        "application/json",
        '{"status":"success","isPublic":false}',
    )
    plan = service.create_plan(transaction, ["nullable_default_fail_open"])
    run = service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True)
    assert run.result.final_classification == "confirmed_bypass"
    assert run.selected_candidate.body_preview == "{}"
    client.close()


def test_active_is_loopback_only_and_requires_confirmation():
    service, client = _service()
    transaction = _transaction(
        "POST",
        "/node/api/register/verify",
        "{}",
        "application/json",
        "{}",
    )
    external = transaction.model_copy(
        update={
            "request": transaction.request.model_copy(
                update={"url": "https://example.com/api/register/verify"}
            )
        }
    )
    try:
        service.create_plan(external, [])
    except AuthenticationActiveError as exc:
        assert exc.code == "AUTH_ACTIVE_LOCAL_ONLY"
    else:
        raise AssertionError("external target was accepted")

    plan = service.create_plan(transaction, ["loose_equality_coercion"])
    try:
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, False)
    except AuthenticationActiveError as exc:
        assert exc.code == "AUTH_ACTIVE_CONFIRMATION_REQUIRED"
    else:
        raise AssertionError("unconfirmed run was accepted")
    client.close()


def test_authentication_active_api_contract():
    service, client = _service(body='{"status":"success","verified":true}')
    app = create_app(authentication_active_service=service)
    api = TestClient(app)
    transaction = _transaction(
        "POST",
        "/node/api/register/verify",
        '{"email":"user@lab.test","emailVerified":"1"}',
        "application/json",
        '{"status":"success","verified":true}',
    )
    plan = api.post(
        "/api/v1/authentication/active/plan",
        json={
            "transaction": transaction.model_dump(),
            "hypothesis_types": ["loose_equality_coercion"],
        },
    )
    assert plan.status_code == 200
    body = plan.json()
    run = api.post(
        "/api/v1/authentication/active/runs",
        json={
            "plan_id": body["plan_id"],
            "candidate_id": body["candidates"][0]["candidate_id"],
            "user_confirmed": True,
        },
    )
    assert run.status_code == 200
    confirmation = api.post(
        f"/api/v1/authentication/active/runs/{run.json()['run_id']}/confirm"
    )
    assert confirmation.status_code == 200
    assert confirmation.json()["confirmed"] is True
    client.close()


@dataclass
class _Hit:
    logic_id: str
    category: str
    source_url: str
    text: str
    score: float


class _Retrieval:
    def retrieve(self, _transaction, top_k=5):
        return [
            _Hit(
                "LOGIC-EQUAL-001",
                "loose_equality_coercion",
                "synthetic://auth/equal",
                "String one may be coerced to boolean true.",
                0.82,
            )
        ]


class _PlannerModel:
    def __init__(self, invalid=False):
        self.invalid = invalid
        self.prompt = ""
        self.schema = None

    def generate_structured(self, prompt, schema):
        self.prompt = prompt
        self.schema = schema
        candidate_id = (
            "not-allowed"
            if self.invalid
            else schema["properties"]["candidate_id"]["enum"][0]
        )
        variant_id = schema["properties"]["variant_ids"]["items"]["enum"][0]
        logic_id = schema["properties"]["used_logic_ids"]["items"]["enum"][0]
        return GenerationResult(
            json.dumps(
                {
                    "candidate_id": candidate_id,
                    "variant_ids": [variant_id],
                    "used_logic_ids": [logic_id],
                    "hypothesis": (
                        "A string boolean may skip the code check through "
                        "loose equality."
                    ),
                    "reason": "The retrieved coercion note matches the request.",
                }
            ),
            10,
            8,
            "stop",
        )


def test_active_planner_uses_retrieved_notes_and_llm_choice():
    model = _PlannerModel()
    service = AuthenticationActiveService(
        sender=_sender(200, '{"status":"success","verified":true}'),
        retrieval=_Retrieval(),
        llm_client=model,
    )
    transaction = _transaction(
        "POST",
        "/node/api/register/verify",
        '{"email":"user@lab.test","emailVerified":"1"}',
        "application/json",
        '{"status":"success","verified":true}',
    )
    plan = service.create_plan(transaction, [])
    assert plan.selected_candidate_id == plan.candidates[0].candidate_id
    assert plan.selected_variant_ids == ["loose_equality_coercion-1-v1"]
    assert plan.used_logic_ids == ["LOGIC-EQUAL-001"]
    assert plan.hypothesis
    assert plan.decision_reason
    assert plan.retrieved_sources[0].logic_id == "LOGIC-EQUAL-001"
    assert "String one may be coerced" in model.prompt
    assert model.schema["type"] == "object"


def test_active_planner_rejects_candidate_outside_llm_enum():
    service = AuthenticationActiveService(
        sender=_sender(200, "{}"),
        retrieval=_Retrieval(),
        llm_client=_PlannerModel(invalid=True),
    )
    transaction = _transaction(
        "POST",
        "/node/api/register/verify",
        '{"email":"user@lab.test","emailVerified":"1"}',
        "application/json",
        "{}",
    )
    try:
        service.create_plan(transaction, [])
    except AuthenticationActiveError as exc:
        assert exc.code == "AUTH_ACTIVE_OUTPUT_SCHEMA_INVALID"
    else:
        raise AssertionError("invalid LLM candidate was accepted")

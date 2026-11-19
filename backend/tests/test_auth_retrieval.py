import json

import pytest
from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.main import create_app
from app.rag.auth_eval import CASES, as_transaction
from app.rag.auth_query import RUNTIME_PREFIXES, build_observation_query
from app.rag.auth_retrieval import AuthenticationRetrievalService
from app.rag.logic_notes import (
    PARSER_FAMILY,
    AuthenticationIndexError,
    load_logic_notes,
)
from labs.authentication.gateway import RUNTIMES

_CASES = (
    (
        "login_empty_form",
        "POST /login. Content-Type: application/x-www-form-urlencoded. "
        "Empty body. Status 200.",
        PARSER_FAMILY,
    ),
    (
        "reset_content_type_mismatch",
        "POST /reset-password. Content-Type: application/x-www-form-urlencoded. "
        "Body is JSON, so the header and the body disagree.",
        PARSER_FAMILY,
    ),
    (
        "otp_missing_code",
        "POST /otp/verify. Field code is absent. Status 200.",
        PARSER_FAMILY,
    ),
    (
        "login_username_enumeration",
        "POST /login. Response text differs between a username that does not "
        "exist and a username that exists with a wrong password.",
        frozenset({"username_enumeration"}),
    ),
)


def test_logic_notes_keep_the_corrected_mechanisms():
    notes = {note.logic_id: note for note in load_logic_notes()}
    assert len(notes) == 22
    parser = notes["LOGIC-PARSER-001"].text
    assert "absent from the parser's result" in parser
    assert "may be observed as null by the application" in parser
    assert "stored comparison value is also empty" in parser
    assert "null === null still passes when both sides are missing" in parser
    assert "parser yields null" not in parser
    compare = notes["LOGIC-COMPARE-002"].text
    assert "null === null still passes when both sides are missing" in compare
    assert "does not treat null as equal to a stored value" not in compare
    session = notes["LOGIC-SESSION-002"].text
    assert "These are review signals" in session
    enumeration = notes["LOGIC-ENUM-001"].text
    assert "a username that does not exist" in enumeration
    assert "a username that exists with a wrong password" in enumeration
    for note in notes.values():
        assert "logic_id" not in note.text
        assert note.source_url.startswith(("https://", "synthetic://"))
    assert notes["LOGIC-EQUAL-001"].category == "loose_equality_coercion"
    assert notes["LOGIC-COERCE-001"].category == "scalar_type_coercion"
    assert notes["LOGIC-ZERO-001"].category == "missing_boolean_zero_value"
    assert notes["LOGIC-DEFAULT-001"].category == "nullable_default_fail_open"
    assert notes["LOGIC-COLLECTION-001"].category == "form_collection_truthiness"


def _transaction(
    method: str,
    path: str,
    *,
    body: str | None,
    status: int,
    content_type: str,
    response_body: str = "",
    request_headers: dict | None = None,
    response_headers: dict | None = None,
) -> HttpTransaction:
    headers = {"Content-Type": content_type}
    if request_headers:
        headers.update(request_headers)
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": f"http://lab.local{path}",
                "headers": headers,
                "body": body,
            },
            "response": {
                "status_code": status,
                "headers": response_headers or {},
                "body": response_body,
            },
        }
    )


_TRANSACTIONS = (
    (
        "login_empty_form",
        _transaction(
            "POST",
            "/login",
            body="",
            status=200,
            content_type="application/x-www-form-urlencoded",
        ),
        PARSER_FAMILY,
    ),
    (
        "reset_content_type_mismatch",
        _transaction(
            "POST",
            "/reset-password",
            body='{"email":"a@example.com"}',
            status=200,
            content_type="application/x-www-form-urlencoded",
        ),
        PARSER_FAMILY,
    ),
    (
        "otp_missing_code",
        _transaction(
            "POST",
            "/otp/verify",
            body="",
            status=200,
            content_type="application/x-www-form-urlencoded",
        ),
        PARSER_FAMILY,
    ),
    (
        "login_username_enumeration",
        _transaction(
            "POST",
            "/login",
            body="username=carlos&password=hunter2",
            status=401,
            content_type="application/x-www-form-urlencoded",
            response_body=(
                "a username that does not exist. "
                "a username that exists with a wrong password. hunter2"
            ),
            request_headers={"Authorization": "Bearer super-secret-token"},
            response_headers={"Set-Cookie": "session=cookie-secret; Path=/"},
        ),
        frozenset({"username_enumeration"}),
    ),
)


def test_observation_query_redacts_secrets_and_keeps_field_names():
    _name, transaction, _categories = _TRANSACTIONS[3]
    query = build_observation_query(transaction)
    assert "hunter2" not in query
    assert "super-secret-token" not in query
    assert "cookie-secret" not in query
    assert "[redacted]" in query
    assert "Body fields: username, password." in query
    assert "a username that does not exist" in query
    assert "a username that exists with a wrong password" in query
    assert "LOGIC-" not in query


def test_short_password_does_not_redact_letters_inside_words():
    transaction = _transaction(
        "POST",
        "/php/login",
        body='{"username":"g","password":"g"}',
        status=401,
        content_type="application/json",
        response_body='{"status":"error","message":"Invalid credentials"}',
    )

    query = build_observation_query(transaction)

    assert "POST /php/login." in query
    assert "username: string" in query
    assert "password: string [redacted]" in query
    assert 'Response fields: status: string "error"; message: string.' in query
    assert "lo[redacted]in" not in query
    assert "strin[redacted]" not in query
    assert "messa[redacted]e" not in query


@pytest.mark.parametrize(
    ("transaction", "expected"),
    (
        (
            _transaction(
                "POST",
                "/verify",
                body='{"email":"user@lab.test","emailVerified":"1"}',
                status=200,
                content_type="application/json",
                response_body='{"verified":true}',
            ),
            (
                'emailVerified: string "1"',
                "The verification code field is absent.",
                "verified: boolean true",
            ),
        ),
        (
            _transaction(
                "POST",
                "/pay",
                body='{"amount":"0"}',
                status=200,
                content_type="application/json",
                response_body='{"amount":0,"payment_status":"approved"}',
            ),
            ('amount: string "0"', "amount: number 0", "approved"),
        ),
        (
            _transaction(
                "POST",
                "/change",
                body='{"new_email":"next@lab.test"}',
                status=200,
                content_type="application/json",
                response_body='{"email":"next@lab.test"}',
            ),
            ("Request boolean guard fields present: none.", "new_email: string"),
        ),
        (
            _transaction(
                "POST",
                "/profile",
                body="{}",
                status=200,
                content_type="application/json",
                response_body='{"isPublic":true}',
            ),
            ("Request object has no fields.", "isPublic: boolean true"),
        ),
        (
            _transaction(
                "POST",
                "/remember",
                body="remember_me[]=false",
                status=200,
                content_type="application/x-www-form-urlencoded",
                response_body='{"remember":"persistent"}',
            ),
            ('remember_me[]: collection containing "false"', "persistent"),
        ),
    ),
)
def test_observation_query_preserves_typed_lab_signals(transaction, expected):
    query = build_observation_query(transaction)
    for phrase in expected:
        assert phrase in query


def test_runtime_prefixes_match_the_gateway():
    assert RUNTIME_PREFIXES == set(RUNTIMES)


def test_gateway_attack_notes_are_in_the_top_five(logic_index):
    gateway_cases = [case for case in CASES if case["case_id"].startswith("gateway-")]
    assert len(gateway_cases) == 7
    for case in gateway_cases:
        query = build_observation_query(as_transaction(case))
        hits = [hit.logic_id for hit in logic_index.search(query, top_k=5)]
        assert set(case["expected_logic_ids"]) & set(hits), (case["case_id"], hits)


def test_startup_does_not_load_the_embedding_model():
    app = create_app()
    assert app.state.auth_retrieval._index is None


def test_missing_index_is_an_error_before_the_model_loads(tmp_path, monkeypatch):
    calls = []

    def fail(*_args, **_kwargs):
        calls.append("load")
        raise AssertionError("missing index loaded the model")

    monkeypatch.setattr("app.rag.logic_index.SentenceTransformer", fail)
    with pytest.raises(AuthenticationIndexError, match="missing"):
        from app.rag.logic_index import LogicIndex

        LogicIndex.load(tmp_path, load_logic_notes())
    assert calls == []


@pytest.fixture(scope="module")
def logic_index():
    from app.rag.logic_index import LogicIndex

    return LogicIndex.build(load_logic_notes())


@pytest.mark.parametrize(
    ("name", "query", "categories"),
    _CASES,
    ids=[case[0] for case in _CASES],
)
def test_retrieval_recall_at_5(logic_index, name, query, categories, capsys):
    assert "LOGIC-" not in query
    hits = logic_index.search(query, top_k=5)
    detail = ", ".join(f"{hit.logic_id} {hit.score:.3f}" for hit in hits)
    with capsys.disabled():
        print(f"{name}: {detail}")
    found = {hit.category for hit in hits}
    assert found & set(categories), f"{name} missed; top5={detail}"


@pytest.mark.parametrize(
    ("name", "transaction", "categories"),
    _TRANSACTIONS,
    ids=[case[0] for case in _TRANSACTIONS],
)
def test_transaction_query_recall_at_5(
    logic_index, name, transaction, categories, capsys
):
    query = build_observation_query(transaction)
    assert "LOGIC-" not in query
    hits = logic_index.search(query, top_k=5)
    detail = ", ".join(f"{hit.logic_id} {hit.score:.3f}" for hit in hits)
    with capsys.disabled():
        print(f"transaction {name}: {query}")
        print(f"transaction {name}: {detail}")
    found = {hit.category for hit in hits}
    assert found & set(categories), f"{name} missed; top5={detail}"


def test_saved_index_reloads_the_same_notes(logic_index, tmp_path):
    from app.rag.logic_index import LogicIndex

    logic_index.save(tmp_path)
    reloaded = LogicIndex.load(tmp_path, load_logic_notes())
    query = build_observation_query(_TRANSACTIONS[0][1])
    original = [hit.logic_id for hit in logic_index.search(query)]
    loaded = [hit.logic_id for hit in reloaded.search(query)]
    assert loaded == original


def test_stale_manifest_does_not_load_the_model(logic_index, tmp_path, monkeypatch):
    from app.rag.logic_index import LogicIndex

    logic_index.save(tmp_path)
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    manifest["corpus_hash"] = "0" * 64
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def fail(*_args, **_kwargs):
        raise AssertionError("stale index loaded the model")

    monkeypatch.setattr("app.rag.logic_index.SentenceTransformer", fail)
    with pytest.raises(AuthenticationIndexError, match="does not match"):
        LogicIndex.load(tmp_path, load_logic_notes())


def test_retrieve_api_repeats_the_same_top_five(logic_index):
    service = AuthenticationRetrievalService(index=logic_index)
    client = TestClient(create_app(auth_retrieval_service=service))
    payload = _TRANSACTIONS[0][1].model_dump()
    first = client.post("/api/v1/authentication/retrieve", json=payload)
    second = client.post("/api/v1/authentication/retrieve", json=payload)
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json() == second.json()
    notes = first.json()["retrieved_notes"]
    assert len(notes) == 5
    assert notes[0]["logic_id"].startswith("LOGIC-")
    assert "content" in notes[0]
    assert notes[0]["source_url"].startswith("https://")
    assert {item["category"] for item in notes} & PARSER_FAMILY


def test_retrieve_api_reports_a_missing_index(tmp_path):
    service = AuthenticationRetrievalService(index_dir=tmp_path)
    client = TestClient(create_app(auth_retrieval_service=service))
    response = client.post(
        "/api/v1/authentication/retrieve",
        json=_TRANSACTIONS[0][1].model_dump(),
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "AUTH_INDEX_NOT_READY"

import json
from urllib.parse import urlsplit

from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.rag.authorization_analysis_service import AuthorizationAnalysisService
from app.rag.authorization_retrieval import AuthorizationRetrievalService
from app.services.authorization_active_service import AuthorizationActiveService
from labs.authorization.service import create_app

_LABS = (
    (
        "GET",
        "http://127.0.0.1:9020/idor/orders?id=1337",
        "bob-order",
        "direct_object_reference",
    ),
    (
        "GET",
        "http://127.0.0.1:9020/array/documents?document_id=2337",
        "bob-document",
        "collection_parameter_bypass",
    ),
    (
        "GET",
        "http://127.0.0.1:9020/hpp/messages?message_id=3337",
        "bob-message",
        "http_parameter_pollution",
    ),
    (
        "GET",
        "http://127.0.0.1:9020/method/reports/4337",
        "bob-report",
        "method_authorization_mismatch",
    ),
    (
        "GET",
        "http://127.0.0.1:9020/override/receipts/5337",
        "bob-receipt",
        "method_override",
    ),
)


class _ReadingModel:
    """Reads the supplied notes and chooses only those requests."""

    def generate_structured(self, prompt, schema):
        payload = _payload(prompt)
        required = schema.get("required", [])
        if "real_bug" in required:
            body = payload.get("replay_body") or ""
            text = json.dumps(
                {
                    "real_bug": '"owner":"bob"' in body,
                    "used_logic_ids": list(payload.get("selected_logic_ids") or []),
                    "reason": "The replay shows another actor's object.",
                }
            )
        elif "variant_ids" in required:
            variants = list(payload.get("variants") or [])[:5]
            used: list[str] = []
            for item in variants:
                for logic_id in item.get("logic_ids") or []:
                    if logic_id not in used:
                        used.append(logic_id)
            notes = payload.get("notes") or [{}]
            text = json.dumps(
                {
                    "candidate_id": payload.get("candidate_id"),
                    "variant_ids": [item["variant_id"] for item in variants],
                    "used_logic_ids": used,
                    "hypothesis": notes[0].get("category") or "horizontal_idor",
                    "reason": "The retrieved notes name these requests.",
                }
            )
        else:
            evidence = _evidence_phrase(schema)
            kind = schema["properties"]["hypotheses"]["items"]["properties"]["type"]
            text = json.dumps(
                {
                    "endpoint_function": "Object boundary review.",
                    "hypotheses": [
                        {
                            "type": kind["enum"][0],
                            "reason": "The observation names an object reference.",
                            "evidence": [evidence],
                            "missing_information": [],
                            "recommended_checks": [],
                        }
                    ],
                }
            )
        return type("Result", (), {"text": text})()


class _LabSender:
    def __init__(self, client: TestClient):
        self._client = client

    def request(self, method, url, headers=None, content=b""):
        parts = urlsplit(url)
        path = parts.path
        if parts.query:
            path = f"{path}?{parts.query}"
        return self._client.request(method, path, headers=headers, content=content)


def test_local_labs_complete_authorization_rag_and_active_flow():
    client = TestClient(create_app())
    retrieval = AuthorizationRetrievalService()
    model = _ReadingModel()
    analysis = AuthorizationAnalysisService(retrieval, model)
    active = AuthorizationActiveService(
        _LabSender(client),
        retrieval=retrieval,
        llm_client_factory=lambda: model,
    )
    for method, url, marker, category in _LABS:
        transaction = _baseline(client, method, url)
        review = analysis.analyze(transaction)
        assert review["needs_verification"] is True, url
        assert review["retrieved_sources"], url
        assert _parameter(url) in review["observed"], url
        plan = active.create_plan(transaction)
        assert plan.retrieved_sources, url
        run = active.start_run(plan.plan_id, plan.selected_candidate_id, True)
        assert run.result.final_classification == "confirmed_horizontal_idor", url
        index = run.result.tested_variant_ids.index(run.result.winning_variant_id)
        assert run.result.evidence[index].marker == marker, url
        note_ids = [
            logic_id
            for mutation in run.result.mutations
            if mutation.variant_id == run.result.winning_variant_id
            for logic_id in mutation.logic_ids
        ]
        retrieved = {item.logic_id: item.category for item in plan.retrieved_sources}
        assert note_ids, url
        assert note_ids[0] in retrieved, url
        assert retrieved[note_ids[0]] == category, url
        if category == "method_override":
            headers = run.result.evidence[index].request.relevant_headers
            assert "X-HTTP-Method-Override: GET" in headers, url
        confirmed = active.confirm(run.run_id)
        assert confirmed.confirmed is True, url
        assert note_ids[0] in confirmed.explanation, url


def _baseline(client: TestClient, method: str, url: str) -> HttpTransaction:
    path = url.split("://", 1)[1].split("/", 1)[1]
    path = "/" + path
    headers = {"Accept": "text/html"} if "/override/" in url else {}
    response = client.request(method, path, headers=headers)
    assert response.status_code == 200, url
    return HttpTransaction.model_validate(
        {
            "request": {"method": method, "url": url, "headers": headers},
            "response": {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "body": response.text,
            },
        }
    )


def _parameter(url: str) -> str:
    query = urlsplit(url).query
    if query:
        return query.split("&", 1)[0]
    return urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]


def _payload(prompt: str) -> dict:
    start = prompt.rfind("\n{")
    raw = prompt[start + 1 :] if start >= 0 else prompt[prompt.find("{") :]
    return json.loads(raw)


def _evidence_phrase(schema: dict) -> str:
    items = schema["properties"]["hypotheses"]["items"]["properties"]["evidence"][
        "items"
    ]
    phrases = items.get("enum") or []
    assert phrases
    return phrases[0]

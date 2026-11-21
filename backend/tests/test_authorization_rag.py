import json
from pathlib import Path

from app.rag.logic_notes import authorization_corpus, load_logic_notes

_ROOT = Path(__file__).resolve().parents[1]
_RESEARCH = _ROOT / "data" / "research" / "authorization"


def test_every_authorization_source_has_extracted_text_and_logic_mapping():
    raw_files = {
        path.relative_to(_RESEARCH).as_posix()
        for path in (_RESEARCH / "raw").rglob("*.md")
    }
    records = [
        json.loads(line)
        for line in (_RESEARCH / "sources.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    by_raw = {record["raw_file"]: record for record in records}
    notes = {
        note.logic_id for note in load_logic_notes(authorization_corpus().notes_dir)
    }

    assert set(by_raw) >= raw_files
    for raw_file in raw_files:
        record = by_raw[raw_file]
        extracted = record.get("extracted_file")
        logic_ids = record.get("logic_ids") or [record.get("logic_id")]
        assert extracted, raw_file
        assert (_RESEARCH / extracted).is_file(), raw_file
        assert set(item for item in logic_ids if item) <= notes, raw_file


def test_query_builder_covers_object_boundaries_without_secrets():
    from app.domain.models.http_transaction import HttpTransaction
    from app.rag.authorization_query import build_authorization_observation

    def observe(
        method,
        url,
        headers=None,
        body="",
        content_type="",
        response_body="{}",
        response_headers=None,
    ):
        request_headers = dict(headers or {})
        if content_type:
            request_headers["Content-Type"] = content_type
        return build_authorization_observation(
            HttpTransaction.model_validate(
                {
                    "request": {
                        "method": method,
                        "url": url,
                        "headers": request_headers,
                        "body": body,
                    },
                    "response": {
                        "status_code": 200,
                        "headers": response_headers or {},
                        "body": response_body,
                    },
                }
            )
        )

    direct = observe("GET", "http://127.0.0.1:9020/idor/orders/1338")
    assert "Path object references: 1338 (numeric)." in direct
    static = observe("GET", "http://127.0.0.1:9020/static/1337.png")
    assert "Path object references:" not in static
    form = observe(
        "POST",
        "http://127.0.0.1:9020/files/upload",
        body="file_id=7331",
        content_type="application/x-www-form-urlencoded",
    )
    assert "Body object references: file_id=7331 (numeric)." in form
    payload = observe(
        "PUT",
        "http://127.0.0.1:9020/api/profile",
        body='{"owner_id":1338}',
        content_type="application/json",
    )
    assert "Body object references: owner_id=1338 (numeric)." in payload
    uuid = "123e4567-e89b-12d3-a456-426614174000"
    assert "Object reference kind: UUID." in observe(
        "GET", "http://127.0.0.1:9020/orders/" + uuid
    )
    brackets = observe(
        "GET",
        "http://127.0.0.1:9020/array/documents?document_id[]=2337&document_id[0]=2338",
    )
    assert "Collection parameters:" in brackets
    repeated = observe(
        "GET", "http://127.0.0.1:9020/hpp/messages?message_id=3337&message_id=3338"
    )
    assert "Query object references: message_id=3337 (numeric);" in repeated
    assert "message_id=3338 (numeric)." in repeated
    assert "Duplicate parameter names: message_id." in repeated
    order = observe("GET", "http://127.0.0.1:9020/idor/orders?id=1337")
    assert "Query object references: id=1337 (numeric)." in order
    both = observe(
        "POST",
        "http://127.0.0.1:9020/api/documents?document_id=2337",
        body="document_id=2338",
        content_type="application/x-www-form-urlencoded",
    )
    assert "Duplicate parameter names: document_id." in both
    method = observe(
        "POST",
        "http://127.0.0.1:9020/override/receipts/5338",
        body="_method=GET",
        content_type="application/x-www-form-urlencoded",
        headers={"X-HTTP-Method-Override": "GET", "X-Method-Override": "GET"},
    )
    assert "_method: GET" in method
    assert "X-HTTP-Method-Override: GET" in method
    assert "X-Method-Override: GET" in method
    redirect = observe(
        "GET",
        "http://127.0.0.1:9020/orders/1338",
        response_body='{"owner":"bob","marker":"bob-order"}',
        response_headers={"Location": "/orders/1338"},
    )
    assert "Location: /orders/1338." in redirect
    assert "Response body is present with the redirect." in redirect
    assert "Response owner fields:" in redirect
    cookie = "session=" + ("zz" * 4)
    hidden = observe(
        "GET",
        "http://127.0.0.1:9020/login",
        headers={"Cookie": cookie, "Authorization": "Bearer secret-token"},
        body="password=g",
        content_type="application/x-www-form-urlencoded",
    )
    assert cookie not in hidden
    assert "Bearer" not in hidden
    assert "/login" in hidden

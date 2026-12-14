import json

import pytest

from app.domain.models.http_transaction import HttpRequestData
from app.services.input_surface import (
    InputSurfaceError,
    detect_type,
    map_inputs,
    mutate,
    mutate_json_value,
    mutate_name,
    original,
    validate_target,
)


def request(**overrides) -> HttpRequestData:
    data = {
        "method": "POST",
        "url": "http://lab.test/shop/42/items/3f2c9a1b-0000-4000-8000-123456789abc?page=2&q=red+shoes&q=blue",
        "headers": {
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": "session=abc123; theme=dark",
            "User-Agent": "UnitTest/1.0",
            "Referer": "http://lab.test/",
            "Accept": "text/html",
        },
        "body": "name=alice&csrf_token=zzz&age=30",
    }
    data.update(overrides)
    return HttpRequestData.model_validate(data)


def by_id(req: HttpRequestData):
    inputs, limitations = map_inputs(req)
    return {item.input_id: item for item in inputs}, limitations


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1", "integer"),
        ("-12", "integer"),
        ("3.14", "decimal"),
        ("TRUE", "boolean"),
        ("3f2c9a1b-0000-4000-8000-123456789abc", "uuid"),
        ("a@b.co", "email"),
        ("https://example.test/x", "url"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "jwt"),
        ('{"a": 1}', "json"),
        ("2026-12-06", "date"),
        ("2026-12-06T10:15:00Z", "date"),
        ("", "empty"),
        ("Gifts", "string"),
        ("{not json", "string"),
    ],
)
def test_data_type_detection(value, expected):
    assert detect_type(value) == expected


def test_maps_query_path_form_cookie_and_header_inputs():
    inputs, limitations = by_id(request())

    assert limitations == []
    assert list(inputs) == [
        "query:page:1",
        "query:q:1",
        "query:q:2",
        "path:1:1",
        "path:3:1",
        "form:name:1",
        "form:csrf_token:1",
        "form:age:1",
        "cookie:session:1",
        "cookie:theme:1",
        "header:User-Agent:1",
        "header:Referer:1",
    ]
    assert inputs["query:q:1"].value == "red shoes"
    assert inputs["query:q:2"].occurrence == 2
    assert inputs["path:1:1"].value == "42"
    assert all(item.testable for item in inputs.values())
    # Query, form and JSON inputs are suggested unless they look like anti-forgery tokens.
    suggested = {key for key, item in inputs.items() if item.suggested}
    assert suggested == {
        "query:page:1",
        "query:q:1",
        "query:q:2",
        "form:name:1",
        "form:age:1",
    }
    models = {key: item.to_model() for key, item in inputs.items()}
    assert models["query:page:1"].data_type == "integer"
    assert models["path:3:1"].data_type == "uuid"
    assert models["form:name:1"].location == "form"
    # A session cookie value is not shown in the input list.
    assert models["cookie:session:1"].value_preview == "•" * 6
    assert models["cookie:theme:1"].value_preview == "dark"


def test_maps_json_leaves_with_pointers_and_skips_booleans_and_nulls():
    req = request(
        url="http://lab.test/api/users",
        headers={"Content-Type": "application/json"},
        body=json.dumps(
            {
                "user": {"name": "alice", "age": 30, "admin": False, "note": None},
                "tags": ["a", "b"],
                "a/b": "slash",
            }
        ),
    )
    inputs, _ = by_id(req)

    assert list(inputs) == [
        "json:/user/name:1",
        "json:/user/age:1",
        "json:/tags/0:1",
        "json:/tags/1:1",
        "json:/a~1b:1",
    ]
    assert inputs["json:/user/age:1"].value == "30"
    assert inputs["json:/user/age:1"].to_model().data_type == "integer"
    assert all(item.suggested for item in inputs.values())


XML_BODY = (
    '<?xml version="1.0"?><stockCheck><productId>1</productId>'
    "<storeId>2</storeId></stockCheck>"
)


def test_xml_leaf_values_are_replaced_in_place():
    req = request(
        url="http://lab.test/stock",
        headers={"Content-Type": "application/xml"},
        body=XML_BODY,
    )
    inputs, _ = by_id(req)

    assert list(inputs) == ["xml:productId:1", "xml:storeId:1"]
    assert all(item.testable and item.suggested for item in inputs.values())
    mutated = mutate(req, inputs["xml:storeId:1"], "2 AND 1<2 & 'x'")
    assert mutated.body == XML_BODY.replace(
        "<storeId>2<", "<storeId>2 AND 1&lt;2 &amp; 'x'<"
    )
    assert snapshot(mutated)["xml:productId:1"] == "1"


def test_alternate_encodings_change_the_wire_form_only():
    xml = request(
        url="http://lab.test/stock",
        headers={"Content-Type": "application/xml"},
        body=XML_BODY,
    )
    inputs, _ = by_id(xml)
    encoded = mutate(xml, inputs["xml:storeId:1"], "2 AND 1=1", "entities")
    assert "AND" not in encoded.body
    assert (
        "<storeId>&#x32;&#x20;&#x41;&#x4e;&#x44;&#x20;&#x31;&#x3d;&#x31;</storeId>"
        in (encoded.body)
    )

    api = request(
        headers={"Content-Type": "application/json"},
        body=json.dumps({"id": "7", "note": "keep"}),
    )
    inputs, _ = by_id(api)
    escaped = mutate(api, inputs["json:/id:1"], "7 AND 1=1", "unicode")
    assert "AND" not in escaped.body
    # The JSON parser of the application restores the same value.
    assert json.loads(escaped.body) == {"id": "7 AND 1=1", "note": "keep"}
    with pytest.raises(InputSurfaceError):
        mutate(api, inputs["json:/id:1"], "x", "entities")


def test_operator_variants_for_json_and_form_inputs():
    api = request(
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "wiener", "password": "peter"}),
    )
    inputs, _ = by_id(api)
    mutated = mutate_json_value(api, inputs["json:/password:1"], {"$ne": "zz"})
    assert json.loads(mutated.body) == {"username": "wiener", "password": {"$ne": "zz"}}

    form = request()
    inputs, _ = by_id(form)
    renamed = mutate_name(form, inputs["form:name:1"], "name[$ne]", "zz")
    assert "name%5B%24ne%5D=zz" in renamed.body
    assert renamed.url == original(form).url
    with pytest.raises(InputSurfaceError):
        mutate_name(form, inputs["cookie:theme:1"], "theme[$ne]", "zz")


def test_unknown_body_is_reported_as_a_limitation():
    req = request(
        headers={"Content-Type": "application/octet-stream"}, body="\x00\x01raw"
    )
    _, limitations = by_id(req)
    assert any("not listed" in item for item in limitations)


def snapshot(mutated) -> dict:
    """Every input of a mutated request, by id, so a test can diff two requests."""
    again = HttpRequestData(
        method=mutated.method,
        url=mutated.url,
        headers=dict(mutated.headers),
        body=mutated.body,
    )
    inputs, _ = map_inputs(again)
    return {item.input_id: item.value for item in inputs}


PAYLOAD = 'x\'"<im-1 a="1">{{7*7}} %;'


@pytest.mark.parametrize(
    "input_id",
    [
        "query:page:1",
        "query:q:2",
        "path:1:1",
        "form:name:1",
        "form:age:1",
        "cookie:theme:1",
        "header:User-Agent:1",
    ],
)
def test_mutation_changes_exactly_one_input(input_id):
    req = request()
    inputs, _ = by_id(req)
    before = snapshot(original(req))

    mutated = mutate(req, inputs[input_id], PAYLOAD)
    after = snapshot(mutated)

    changed = {key for key in before if before[key] != after.get(key)}
    expected = PAYLOAD
    if input_id.startswith("cookie:"):
        # Only characters that would end the cookie pair are percent-encoded.
        expected = PAYLOAD.replace(";", "%3B")
    assert changed == {input_id}
    assert after[input_id] == expected
    assert set(after) == set(before)
    assert mutated.method == "POST"
    # Framing headers are rebuilt by the client, never copied.
    assert not any(
        name.lower() in {"content-length", "host"} for name, _ in mutated.headers
    )


def test_json_mutation_changes_exactly_one_leaf_and_keeps_the_rest():
    body = {"user": {"name": "alice", "age": 30}, "tags": ["a", "b"]}
    req = request(
        url="http://lab.test/api/users?keep=1",
        headers={"Content-Type": "application/json"},
        body=json.dumps(body),
    )
    inputs, _ = by_id(req)

    mutated = mutate(req, inputs["json:/tags/1:1"], PAYLOAD)

    assert json.loads(mutated.body) == {
        "user": {"name": "alice", "age": 30},
        "tags": ["a", PAYLOAD],
    }
    assert mutated.url == "http://lab.test/api/users?keep=1"


def test_query_mutation_keeps_duplicates_and_encodes_the_payload():
    req = request()
    inputs, _ = by_id(req)

    mutated = mutate(req, inputs["query:q:1"], "a b'&c=d")

    assert mutated.url.endswith("?page=2&q=a+b%27%26c%3Dd&q=blue")
    assert mutated.request_line.startswith("POST /shop/42/items/")
    assert mutated.body == req.body


def test_header_value_cannot_inject_a_new_header():
    req = request()
    inputs, _ = by_id(req)

    mutated = mutate(req, inputs["header:Referer:1"], "x\r\nX-Injected: 1")

    assert ("Referer", "x X-Injected: 1") in mutated.headers
    assert not any(name == "X-Injected" for name, _ in mutated.headers)


def test_stale_input_is_rejected():
    req = request()
    inputs, _ = by_id(req)
    other = request(url="http://lab.test/shop/42/items/x?other=1", body="other=1")

    with pytest.raises(InputSurfaceError):
        mutate(other, inputs["query:q:2"], "x")
    with pytest.raises(InputSurfaceError):
        mutate(other, inputs["form:age:1"], "x")


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("http://127.0.0.1:9009/x?a=1", True),
        ("https://lab.test/", True),
        ("ftp://lab.test/", False),
        ("http://user:pw@lab.test/", False),
        ("http:///nohost", False),
        ("javascript:alert(1)", False),
    ],
)
def test_target_validation(url, allowed):
    assert validate_target(url) is allowed

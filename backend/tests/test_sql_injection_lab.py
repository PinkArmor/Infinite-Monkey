"""The SQLite lab behaves like a real injectable application, and its patched twin does not."""

import pytest
from fastapi.testclient import TestClient

from labs import sql_injection as lab


def test_numeric_context_is_injectable():
    assert lab.respond("/vulnerable/product", {"productId": "1"})[0] == 200
    status, _, body = lab.respond("/vulnerable/product", {"productId": "1'"})
    assert status == 500
    assert body.startswith("sqlite3.OperationalError: unrecognized token")
    # A doubled quote does not repair a numeric context.
    assert lab.respond("/vulnerable/product", {"productId": "1''"})[0] == 500
    baseline = lab.respond("/vulnerable/product", {"productId": "1"})
    assert lab.respond("/vulnerable/product", {"productId": "1 AND 1=1"}) == baseline
    assert lab.respond("/vulnerable/product", {"productId": "1 AND 1=2"})[0] == 404


def test_string_context_is_injectable_and_follows_quote_parity():
    baseline = lab.respond("/vulnerable/search", {"category": "Gifts"})
    assert baseline[0] == 200
    assert "Gift card" in baseline[2] and "Prototype drone" not in baseline[2]
    assert lab.respond("/vulnerable/search", {"category": "Gifts'"})[0] == 500
    repaired = lab.respond("/vulnerable/search", {"category": "Gifts''"})
    assert repaired[0] == 200 and "No products found" in repaired[2]
    true = lab.respond("/vulnerable/search", {"category": "Gifts' AND '1'='1"})
    false = lab.respond("/vulnerable/search", {"category": "Gifts' AND '1'='2"})
    assert "Gift card" in true[2] and "Gift card" not in false[2]


@pytest.mark.parametrize(
    "value", ["1'", "1''", "1 AND 1=1", "1 AND 1=2", "abc", "1; DROP TABLE products"]
)
def test_patched_product_never_reaches_the_database_with_bad_input(value):
    status, _, body = lab.respond("/patched/product", {"productId": value})
    assert status == 404
    assert "sqlite3" not in body


@pytest.mark.parametrize("value", ["Gifts'", "Gifts' AND '1'='1", "Gifts' OR '1'='1"])
def test_patched_search_treats_the_value_as_data(value):
    status, _, body = lab.respond("/patched/search", {"category": value})
    assert status == 200
    assert "No products found" in body and "sqlite3" not in body


def test_stacked_statements_and_writes_are_rejected_and_data_is_intact():
    status, _, body = lab.respond(
        "/vulnerable/product", {"productId": "1; DROP TABLE products"}
    )
    assert status == 500 and "one statement" in body
    assert lab.respond("/vulnerable/product", {"productId": "1"})[0] == 200
    assert lab.respond("/vulnerable/product", {"productId": "5"})[0] == 200


def test_echo_routes_differ_only_in_encoding():
    assert (
        "<h2><b>x</b></h2>" in lab.respond("/vulnerable/echo", {"msg": "<b>x</b>"})[2]
    )
    assert (
        "&lt;b&gt;x&lt;/b&gt;" in lab.respond("/patched/echo", {"msg": "<b>x</b>"})[2]
    )


def test_http_routes_serve_the_same_pages():
    with TestClient(lab.app) as client:
        ok = client.get("/vulnerable/product", params={"productId": "1"})
        broken = client.get("/vulnerable/product", params={"productId": "1'"})
        index = client.get("/")
        missing = client.get("/nope")
    assert ok.status_code == 200 and "Gift card" in ok.text
    assert broken.status_code == 500
    assert broken.headers["content-type"].startswith("text/plain")
    assert "sqlite3.OperationalError" in broken.text
    assert index.status_code == 200 and "/vulnerable/search" in index.text
    assert missing.status_code == 404


STOCK = (
    '<?xml version="1.0" encoding="UTF-8"?><stockCheck><productId>1</productId>'
    "<storeId>{}</storeId></stockCheck>"
)


def references(text: str) -> str:
    return "".join(f"&#x{ord(char):x};" for char in text)


def test_login_fails_without_engine_text_and_follows_quote_parity():
    def login(username: str, password: str = "peter") -> tuple[int, str, str]:
        return lab.respond(
            "/vulnerable/login", {}, form={"username": username, "password": password}
        )

    assert login("wiener") == (302, lab.HTML, "/account?id=wiener")
    assert login("wiener", "wrong")[0] == 200
    for quotes, status in (("'", 500), ("''", 200), ("'''", 500), ("''''", 200)):
        result = login("wiener" + quotes)
        assert result[0] == status
        assert "sqlite" not in result[2].lower()
    # The comment removes the password check.
    assert login("administrator'--", "x") == (
        302,
        lab.HTML,
        "/account?id=administrator",
    )
    patched = lab.respond(
        "/patched/login", {}, form={"username": "administrator'--", "password": "x"}
    )
    assert patched[0] == 200 and "Invalid username or password" in patched[2]


def test_tracking_cookie_is_a_blind_boolean_channel():
    def page(path: str, value: str) -> str:
        return lab.respond(path, {}, cookies={"TrackingId": value})[2]

    known = "k3Yx9QmTt1pZ"
    assert "Welcome back!" in page("/vulnerable/track", known)
    assert "Welcome back!" in page("/vulnerable/track", known + "' AND '1'='1")
    assert "Welcome back!" not in page("/vulnerable/track", known + "' AND '1'='2")
    # A broken query is swallowed: the page only loses one line.
    broken = lab.respond("/vulnerable/track", {}, cookies={"TrackingId": known + "'"})
    assert broken[0] == 200 and "Welcome back!" not in broken[2]
    assert "Welcome back!" not in page("/patched/track", known + "' AND '1'='1")


def test_stock_filter_reads_the_raw_body_and_the_parser_decodes_after_it():
    def stock(path: str, store: str) -> tuple[int, str, str]:
        return lab.respond(path, {}, body=STOCK.format(store))

    assert stock("/vulnerable/stock", "1") == (200, lab.TEXT, "82 units")
    assert stock("/vulnerable/stock", "1 AND 1=1")[0] == 403
    assert stock("/vulnerable/stock", "1'")[0] == 403
    assert stock("/vulnerable/stock", references("1 AND 1=1"))[2] == "82 units"
    assert stock("/vulnerable/stock", references("1 AND 1=2"))[0] == 400
    assert stock("/patched/stock", references("1 AND 1=1"))[0] == 400
    assert stock("/patched/stock", "2") == (200, lab.TEXT, "28 units")


def test_new_routes_are_served_with_their_methods():
    with TestClient(lab.app) as client:
        login = client.post(
            "/vulnerable/login",
            data={"username": "wiener", "password": "peter"},
            follow_redirects=False,
        )
        tracked = client.get(
            "/vulnerable/track", headers={"Cookie": "TrackingId=k3Yx9QmTt1pZ"}
        )
        stock = client.post(
            "/patched/stock",
            content=STOCK.format("1"),
            headers={"Content-Type": "application/xml"},
        )
        wrong_method = client.get("/vulnerable/login")

    assert (
        login.status_code == 302 and login.headers["location"] == "/account?id=wiener"
    )
    assert "Welcome back!" in tracked.text
    assert stock.text == "82 units"
    assert wrong_method.status_code == 405

"""Loopback-only vulnerable/patched SQL injection lab backed by a real SQLite database.

Run only as a local development lab, for example:
    python -m uvicorn labs.sql_injection:app --host 127.0.0.1 --port 9009

The vulnerable routes build SQL by string concatenation on purpose. The database lives in
memory, is seeded at import and is read-only; statements are run one at a time, so stacked
queries are rejected. Never expose this app outside loopback.

Routes:
    /vulnerable/product?productId=1     numeric context, concatenated
    /vulnerable/search?category=Gifts   string context, concatenated
    /vulnerable/echo?msg=hello          value echoed raw into <h2>
    /vulnerable/login                   POST form; a failing query is a bare 500
    /vulnerable/track                   cookie TrackingId; errors are swallowed and
                                        only a "Welcome back!" line shows a match
    /vulnerable/stock                   POST XML behind a keyword filter that reads
                                        the raw body, before character references
                                        are decoded
    /patched/...                        the same pages with parameters and escaping
"""

import html
import re
import sqlite3
import threading
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from fastapi.responses import Response

app = FastAPI(title="Infinite Monkey SQL Injection Lab")

_PRODUCTS = (
    (1, "Gift card", "Gifts", 25.0, 1),
    (2, "Snow globe", "Gifts", 12.5, 1),
    (3, "Desk lamp", "Lifestyle", 40.0, 1),
    (4, "Travel mug", "Lifestyle", 15.0, 1),
    (5, "Prototype drone", "Gifts", 999.0, 0),
)
_USERS = (("administrator", "s3cure-admin"), ("wiener", "peter"))
_VISITORS = ("k3Yx9QmTt1pZ", "b7Nw2LcRa8vD")
_STOCK = ((1, 1, 82), (1, 2, 28), (2, 1, 67), (2, 2, 20), (3, 1, 5))
_LOCK = threading.Lock()


def _database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:", check_same_thread=False)
    connection.execute(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, "
        "price REAL, released INTEGER)"
    )
    connection.executemany("INSERT INTO products VALUES (?, ?, ?, ?, ?)", _PRODUCTS)
    connection.execute("CREATE TABLE users (username TEXT, password TEXT)")
    connection.executemany("INSERT INTO users VALUES (?, ?)", _USERS)
    connection.execute("CREATE TABLE tracking (id TEXT)")
    connection.executemany("INSERT INTO tracking VALUES (?)", [(v,) for v in _VISITORS])
    connection.execute(
        "CREATE TABLE stock (product_id INTEGER, store_id INTEGER, units INTEGER)"
    )
    connection.executemany("INSERT INTO stock VALUES (?, ?, ?)", _STOCK)
    connection.commit()
    # Read-only from here on: an injected write fails instead of changing the data.
    connection.execute("PRAGMA query_only = ON")
    return connection


_DB = _database()
HTML = "text/html; charset=utf-8"
TEXT = "text/plain; charset=utf-8"


def _rows(query: str, parameters: tuple = ()) -> list[tuple]:
    with _LOCK:
        return _DB.execute(query, parameters).fetchall()


def _error(exc: sqlite3.Error) -> tuple[int, str, str]:
    return 500, TEXT, f"sqlite3.{type(exc).__name__}: {exc}"


def _product_page(rows: list[tuple]) -> tuple[int, str, str]:
    if not rows:
        return 404, HTML, "<h1>Product not found</h1>"
    _, name, category, price = rows[0][:4]
    return (
        200,
        HTML,
        f"<h1>{html.escape(str(name))}</h1>\n"
        f"<p>Category: {html.escape(str(category))}</p>\n"
        f"<p>Price: {price}</p>",
    )


def _search_page(category: str, rows: list[tuple]) -> tuple[int, str, str]:
    lines = [f"<h1>Category: {html.escape(category)}</h1>", "<ul>"]
    lines += [f"<li>{html.escape(str(row[1]))} - {row[3]}</li>" for row in rows]
    lines.append("</ul>")
    if not rows:
        lines.append("<p>No products found.</p>")
    return 200, HTML, "\n".join(lines)


def vulnerable_product(product_id: str) -> tuple[int, str, str]:
    # Deliberately unsafe for a local training target. This is not production code.
    query = "SELECT id, name, category, price FROM products WHERE id = " + product_id
    try:
        return _product_page(_rows(query))
    except (sqlite3.Error, sqlite3.Warning) as exc:
        return _error(exc)


def patched_product(product_id: str) -> tuple[int, str, str]:
    try:
        number = int(product_id)
    except ValueError:
        return 404, HTML, "<h1>Product not found</h1>"
    return _product_page(
        _rows("SELECT id, name, category, price FROM products WHERE id = ?", (number,))
    )


def vulnerable_search(category: str) -> tuple[int, str, str]:
    # Deliberately unsafe for a local training target. This is not production code.
    query = (
        "SELECT id, name, category, price FROM products WHERE category = '"
        + category
        + "' AND released = 1"
    )
    try:
        return _search_page(category, _rows(query))
    except (sqlite3.Error, sqlite3.Warning) as exc:
        return _error(exc)


def patched_search(category: str) -> tuple[int, str, str]:
    return _search_page(
        category,
        _rows(
            "SELECT id, name, category, price FROM products "
            "WHERE category = ? AND released = 1",
            (category,),
        ),
    )


def vulnerable_echo(message: str) -> tuple[int, str, str]:
    # Deliberately unsafe: the value reaches the page without encoding.
    return 200, HTML, f"<html><body>\n<h2>{message}</h2>\n</body></html>"


def patched_echo(message: str) -> tuple[int, str, str]:
    return 200, HTML, f"<html><body>\n<h2>{html.escape(message)}</h2>\n</body></html>"


def _login_page(username: str, rows: list[tuple]) -> tuple[int, str, str]:
    if rows:
        return 302, HTML, f"/account?id={rows[0][0]}"
    return (
        200,
        HTML,
        "<h1>Login</h1>\n<p class=is-warning>Invalid username or password.</p>\n"
        '<form method=POST><input name=username><input name=password type="password">'
        "</form>",
    )


def vulnerable_login(form: dict[str, str]) -> tuple[int, str, str]:
    # Deliberately unsafe for a local training target. This is not production code.
    username, password = form.get("username", ""), form.get("password", "")
    query = (
        "SELECT username FROM users WHERE username = '"
        + username
        + "' AND password = '"
        + password
        + "'"
    )
    try:
        return _login_page(username, _rows(query))
    except (sqlite3.Error, sqlite3.Warning):
        # No engine text: the page only says that something failed.
        return 500, HTML, "<h1>Internal Server Error</h1>"


def patched_login(form: dict[str, str]) -> tuple[int, str, str]:
    username, password = form.get("username", ""), form.get("password", "")
    return _login_page(
        username,
        _rows(
            "SELECT username FROM users WHERE username = ? AND password = ?",
            (username, password),
        ),
    )


def _shop_page(known_visitor: bool) -> tuple[int, str, str]:
    lines = ["<html><body>", "<header><h1>Shop</h1></header>"]
    if known_visitor:
        lines.append("<div>Welcome back!</div>")
    lines += [f"<section><h3>{html.escape(row[1])}</h3></section>" for row in _PRODUCTS]
    lines += [f"<p>Aisle {number}</p>" for number in range(1, 21)]
    lines.append("</body></html>")
    return 200, HTML, "\n".join(lines)


def vulnerable_track(tracking_id: str) -> tuple[int, str, str]:
    # Deliberately unsafe for a local training target. This is not production code.
    query = "SELECT id FROM tracking WHERE id = '" + tracking_id + "'"
    try:
        return _shop_page(bool(_rows(query)))
    except (sqlite3.Error, sqlite3.Warning):
        return _shop_page(False)  # blind: the error is swallowed


def patched_track(tracking_id: str) -> tuple[int, str, str]:
    return _shop_page(
        bool(_rows("SELECT id FROM tracking WHERE id = ?", (tracking_id,)))
    )


_XML_LEAF = re.compile(r"<(productId|storeId)>([^<>]*)</\1>")
# What a pattern-matching filter looks for in the request as it travels.
_FILTER = re.compile(r"['\"]|--|/\*|\b(?:and|or|union|select|sleep)\b", re.IGNORECASE)
JSON = "application/json"


def _stock_values(body: str) -> dict[str, str]:
    # The XML parser decodes character references; the filter never sees the result.
    return {name: html.unescape(value) for name, value in _XML_LEAF.findall(body)}


def _stock_answer(rows: list[tuple]) -> tuple[int, str, str]:
    if not rows:
        return 400, JSON, '"No such product or store"'
    return 200, TEXT, f"{rows[0][0]} units"


def vulnerable_stock(body: str) -> tuple[int, str, str]:
    if _FILTER.search(body.split("?>", 1)[-1]):
        return 403, JSON, '"Attack detected"'
    values = _stock_values(body)
    # Deliberately unsafe for a local training target. This is not production code.
    query = (
        "SELECT units FROM stock WHERE product_id = "
        + values.get("productId", "")
        + " AND store_id = "
        + values.get("storeId", "")
    )
    try:
        return _stock_answer(_rows(query))
    except (sqlite3.Error, sqlite3.Warning):
        return 200, TEXT, "0 units"


def patched_stock(body: str) -> tuple[int, str, str]:
    values = _stock_values(body)
    try:
        product, store = (
            int(values.get("productId", "")),
            int(values.get("storeId", "")),
        )
    except ValueError:
        return 400, JSON, '"No such product or store"'
    return _stock_answer(
        _rows(
            "SELECT units FROM stock WHERE product_id = ? AND store_id = ?",
            (product, store),
        )
    )


ROUTES = {
    "/vulnerable/product": ("productId", vulnerable_product),
    "/patched/product": ("productId", patched_product),
    "/vulnerable/search": ("category", vulnerable_search),
    "/patched/search": ("category", patched_search),
    "/vulnerable/echo": ("msg", vulnerable_echo),
    "/patched/echo": ("msg", patched_echo),
}
# Routes that read something other than one query parameter.
FORM_ROUTES = {"/vulnerable/login": vulnerable_login, "/patched/login": patched_login}
COOKIE_ROUTES = {"/vulnerable/track": vulnerable_track, "/patched/track": patched_track}
XML_ROUTES = {"/vulnerable/stock": vulnerable_stock, "/patched/stock": patched_stock}


def respond(
    path: str,
    query: dict[str, str],
    *,
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str = "",
) -> tuple[int, str, str]:
    """Status, content type and body for a lab path; usable without a server.

    A 302 carries its Location in the body slot.
    """
    if path in FORM_ROUTES:
        return FORM_ROUTES[path](form or {})
    if path in COOKIE_ROUTES:
        return COOKIE_ROUTES[path]((cookies or {}).get("TrackingId", ""))
    if path in XML_ROUTES:
        return XML_ROUTES[path](body)
    route = ROUTES.get(path)
    if route is None:
        return 404, TEXT, "Not found"
    parameter, handler = route
    return handler(query.get(parameter, ""))


async def _serve(request: Request) -> Response:
    raw = (await request.body()).decode("utf-8", "replace")
    status, content_type, body = respond(
        request.url.path,
        dict(request.query_params),
        form=dict(parse_qsl(raw, keep_blank_values=True)),
        cookies=dict(request.cookies),
        body=raw,
    )
    if status == 302:
        return Response(status_code=302, headers={"Location": body})
    return Response(content=body, status_code=status, media_type=content_type)


for _path in ROUTES:
    app.add_api_route(_path, _serve, methods=["GET"])
for _path in COOKIE_ROUTES:
    app.add_api_route(_path, _serve, methods=["GET"])
for _path in (*FORM_ROUTES, *XML_ROUTES):
    app.add_api_route(_path, _serve, methods=["POST"])


@app.get("/")
def index() -> Response:
    links = "".join(
        f'<li><a href="{path}?{parameter}={sample}">{path}</a></li>'
        for path, parameter, sample in (
            ("/vulnerable/product", "productId", "1"),
            ("/vulnerable/search", "category", "Gifts"),
            ("/vulnerable/echo", "msg", "hello"),
            ("/patched/product", "productId", "1"),
            ("/patched/search", "category", "Gifts"),
            ("/patched/echo", "msg", "hello"),
        )
    )
    others = "".join(
        f"<li>{method} {path}: {note}</li>"
        for method, path, note in (
            ("POST", "/vulnerable/login", "form username=wiener&password=peter"),
            ("GET", "/vulnerable/track", f"cookie TrackingId={_VISITORS[0]}"),
            (
                "POST",
                "/vulnerable/stock",
                "XML &lt;stockCheck&gt;&lt;productId&gt;1&lt;/productId&gt;"
                "&lt;storeId&gt;1&lt;/storeId&gt;&lt;/stockCheck&gt;",
            ),
        )
    )
    return Response(
        content=(
            f"<h1>Infinite Monkey SQL Injection Lab</h1><ul>{links}</ul>"
            f"<p>Each of these has a /patched twin:</p><ul>{others}</ul>"
        ),
        media_type=HTML,
    )

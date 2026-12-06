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
    /patched/...                        the same pages with parameters and escaping
"""

import html
import sqlite3
import threading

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
_LOCK = threading.Lock()


def _database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:", check_same_thread=False)
    connection.execute(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, "
        "price REAL, released INTEGER)"
    )
    connection.executemany("INSERT INTO products VALUES (?, ?, ?, ?, ?)", _PRODUCTS)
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


ROUTES = {
    "/vulnerable/product": ("productId", vulnerable_product),
    "/patched/product": ("productId", patched_product),
    "/vulnerable/search": ("category", vulnerable_search),
    "/patched/search": ("category", patched_search),
    "/vulnerable/echo": ("msg", vulnerable_echo),
    "/patched/echo": ("msg", patched_echo),
}


def respond(path: str, query: dict[str, str]) -> tuple[int, str, str]:
    """Status, content type and body for a lab path; usable without a server."""
    route = ROUTES.get(path)
    if route is None:
        return 404, TEXT, "Not found"
    parameter, handler = route
    return handler(query.get(parameter, ""))


def _serve(request: Request) -> Response:
    status, content_type, body = respond(request.url.path, dict(request.query_params))
    return Response(content=body, status_code=status, media_type=content_type)


for _path in ROUTES:
    app.add_api_route(_path, _serve, methods=["GET"])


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
    return Response(
        content=f"<h1>Infinite Monkey SQL Injection Lab</h1><ul>{links}</ul>",
        media_type=HTML,
    )

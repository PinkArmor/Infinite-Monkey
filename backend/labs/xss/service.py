"""Local XSS active-testing lab.

Run from backend:
    python -m uvicorn labs.xss.service:app --host 127.0.0.1 --port 9001
"""

import html
import re
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import Response

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/xss/html")
def xss_html(q: str = "") -> Response:
    return Response(
        _frame("Search the board", f"<p>Hello {q}</p>"),
        media_type="text/html",
    )


@app.get("/xss/attr")
def xss_attr(q: str = "") -> Response:
    return Response(
        _frame("Search box", f'<input value="{q}">'),
        media_type="text/html",
    )


@app.get("/xss/js")
def xss_js(q: str = "") -> Response:
    return Response(
        _frame("Board script", f"<script>const imValue = '{q}';</script>"),
        media_type="text/html",
    )


@app.get("/xss/encoded")
def xss_encoded(q: str = "") -> Response:
    return Response(
        _frame("Encoded note", f"<p>Hello {html.escape(q, quote=True)}</p>"),
        media_type="text/html",
    )


@app.get("/xss/filter/escape-angle")
def xss_filter_escape_angle(q: str = "") -> Response:
    transformed = q.replace("<", "&lt;").replace(">", "&gt;")
    return _html(
        _frame(
            "Filtered search",
            f"<p data-filter='escape-angle'>Hello {transformed}</p>",
        ),
        "escape-angle",
    )


@app.get("/xss/filter/strip-script")
def xss_filter_strip_script(q: str = "") -> Response:
    transformed = re.sub(r"</?\s*script\b", "", q, flags=re.IGNORECASE)
    return _html(
        _frame(
            "Filtered search",
            f"<p data-filter='strip-script'>Hello {transformed}</p>",
        ),
        "strip-script",
    )


@app.get("/xss/filter/block-onerror")
def xss_filter_block_onerror(q: str = "") -> Response:
    transformed = re.sub(
        r"\bonerror\b",
        "blocked-onerror",
        q,
        flags=re.IGNORECASE,
    )
    return _html(
        _frame(
            "Filtered search",
            f"<p data-filter='block-onerror'>Hello {transformed}</p>",
        ),
        "block-onerror",
        filter_hint="onerror_blocked",
    )


@app.get("/xss/filter/attribute-double-quote")
def xss_filter_attribute_double_quote(q: str = "") -> Response:
    transformed = q.replace('"', "&quot;")
    return _html(
        _frame(
            "Search box",
            f'<input data-filter="attribute-double-quote" value="{transformed}">',
        ),
        "attribute-double-quote",
    )


@app.get("/xss/filter/js-string")
def xss_filter_js_string(q: str = "") -> Response:
    transformed = q.replace("\\", "\\\\").replace("'", "\\'")
    return _html(
        _frame("Board script", f"<script>const imValue = '{transformed}';</script>"),
        "js-string-escape",
    )


@app.get("/xss/none")
def xss_none(q: str = "") -> Response:
    return Response(
        _frame("Empty board", "<p>No reflected input here.</p>"),
        media_type="text/html",
    )


@app.post("/xss/form")
async def xss_form(request: Request) -> Response:
    if request.headers.get("content-type", "").split(";", 1)[0] != (
        "application/x-www-form-urlencoded"
    ):
        return Response(status_code=415)
    body = (await request.body()).decode("utf-8", errors="replace")
    name = parse_qs(body, keep_blank_values=True).get("name", [""])[0]
    return Response(
        _frame("Posted note", f"<p>Form {name}</p>"),
        media_type="text/html",
    )


def _frame(title: str, sink: str) -> str:
    return (
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        f"<title>{title}</title><style>{_CSS}</style></head><body>"
        f'<header><p class="mark">Message board</p><h1>{title}</h1></header>'
        f'<section class="banner">{sink}</section>'
        '<section class="grid">'
        "<article><h2>Welcome post</h2><p>Pinned note from the board.</p></article>"
        "<article><h2>Office hours</h2><p>Replies stay on this page.</p></article>"
        "<article><h2>Archive</h2><p>Older notes are listed below.</p></article>"
        "</section></body></html>"
    )


_CSS = (
    "body{margin:0;background:#f3efe6;color:#241c14;font-family:Georgia,serif}"
    "header{background:#243628;color:#f3efe6;padding:20px 28px}"
    "header h1{margin:4px 0 0;font-size:28px}"
    ".mark{margin:0;letter-spacing:.14em;text-transform:uppercase;font-size:12px}"
    ".banner{margin:24px 28px;background:#fffdf8;border:1px solid #ddd4c4;"
    "padding:18px 20px;font-size:22px}"
    ".grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));"
    "gap:14px;padding:0 28px 28px}"
    "article{background:#fffdf8;border:1px solid #ddd4c4;padding:14px}"
    "article h2{margin:0 0 8px;font-size:18px}"
    "article p{margin:0;color:#4d453c}"
)


def _html(body: str, transform: str, *, filter_hint: str | None = None) -> Response:
    headers = {"X-Infinite-Monkey-Transform": transform}
    if filter_hint is not None:
        headers["X-Infinite-Monkey-Filter-Hint"] = filter_hint
    return Response(
        body,
        media_type="text/html",
        headers=headers,
    )

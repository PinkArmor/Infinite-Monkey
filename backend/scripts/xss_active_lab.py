"""Local XSS active-testing lab.

Run:
    python -m uvicorn scripts.xss_active_lab:app --host 127.0.0.1 --port 9001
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
        f"<html><body><p>Hello {q}</p></body></html>",
        media_type="text/html",
    )


@app.get("/xss/attr")
def xss_attr(q: str = "") -> Response:
    return Response(
        f'<html><body><input value="{q}"></body></html>',
        media_type="text/html",
    )


@app.get("/xss/js")
def xss_js(q: str = "") -> Response:
    return Response(
        f"<html><body><script>const imValue = '{q}';</script></body></html>",
        media_type="text/html",
    )


@app.get("/xss/encoded")
def xss_encoded(q: str = "") -> Response:
    return Response(
        f"<html><body><p>Hello {html.escape(q, quote=True)}</p></body></html>",
        media_type="text/html",
    )


@app.get("/xss/filter/escape-angle")
def xss_filter_escape_angle(q: str = "") -> Response:
    transformed = q.replace("<", "&lt;").replace(">", "&gt;")
    return _html(
        "<html><body>"
        f"<p data-filter='escape-angle'>Hello {transformed}</p>"
        "</body></html>",
        "escape-angle",
    )


@app.get("/xss/filter/strip-script")
def xss_filter_strip_script(q: str = "") -> Response:
    transformed = re.sub(r"</?\s*script\b", "", q, flags=re.IGNORECASE)
    return _html(
        "<html><body>"
        f"<p data-filter='strip-script'>Hello {transformed}</p>"
        "</body></html>",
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
        "<html><body>"
        f"<p data-filter='block-onerror'>Hello {transformed}</p>"
        "</body></html>",
        "block-onerror",
        filter_hint="onerror_blocked",
    )


@app.get("/xss/filter/attribute-double-quote")
def xss_filter_attribute_double_quote(q: str = "") -> Response:
    transformed = q.replace('"', "&quot;")
    return _html(
        "<html><body>"
        f'<input data-filter="attribute-double-quote" value="{transformed}">'
        "</body></html>",
        "attribute-double-quote",
    )


@app.get("/xss/filter/js-string")
def xss_filter_js_string(q: str = "") -> Response:
    transformed = q.replace("\\", "\\\\").replace("'", "\\'")
    return _html(
        f"<html><body><script>const imValue = '{transformed}';</script></body></html>",
        "js-string-escape",
    )


@app.get("/xss/none")
def xss_none(q: str = "") -> Response:
    return Response(
        "<html><body><p>No reflected input here.</p></body></html>",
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
        f"<html><body><p>Form {name}</p></body></html>",
        media_type="text/html",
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

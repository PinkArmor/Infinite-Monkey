"""Public port for the five SSTI labs.

Jinja2 is rendered in this Python process. The other four routes are proxied
to the PHP, Java, and Ruby processes started beside this gateway.
"""

from __future__ import annotations

import os
import time

import httpx
from fastapi import FastAPI
from fastapi.responses import Response
from ssti_engines import lab_page, render_jinja

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def _proxy(url: str, params: dict[str, str]) -> Response:
    if not url:
        return Response(
            "Language backend is not configured. Run start_ssti_labs.py.",
            status_code=503,
            media_type="text/plain",
        )
    last_error = "backend unavailable"
    for _ in range(8):
        try:
            upstream = httpx.get(url, params=params, timeout=5.0)
        except httpx.HTTPError as exc:
            last_error = exc.__class__.__name__
            time.sleep(0.25)
            continue
        headers = {}
        powered = upstream.headers.get("x-powered-by")
        server = upstream.headers.get("server")
        if powered:
            headers["X-Powered-By"] = powered
        if server:
            headers["Server"] = server
        return Response(
            upstream.content,
            status_code=upstream.status_code,
            media_type="text/html",
            headers=headers,
        )
    return Response(last_error, status_code=503, media_type="text/plain")


@app.get("/ssti/jinja")
def jinja_lab(message: str = "") -> Response:
    rendered = render_jinja(message)
    return Response(
        lab_page(message, rendered, "Jinja2"),
        media_type="text/html",
        headers={"Server": "Werkzeug/3.0.0 Python/3.12"},
    )


@app.get("/ssti/twig")
def twig_lab(content: str = "") -> Response:
    return _proxy(os.environ.get("TWIG_UPSTREAM", ""), {"content": content})


@app.get("/ssti/smarty")
def smarty_lab(body: str = "") -> Response:
    return _proxy(os.environ.get("SMARTY_UPSTREAM", ""), {"body": body})


@app.get("/ssti/freemarker")
def freemarker_lab(template: str = "") -> Response:
    return _proxy(os.environ.get("FREEMARKER_UPSTREAM", ""), {"template": template})


@app.get("/ssti/erb")
def erb_lab(preview: str = "") -> Response:
    return _proxy(os.environ.get("ERB_UPSTREAM", ""), {"preview": preview})

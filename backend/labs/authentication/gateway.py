"""Prefix routes for the comparison labs.

HTML stays here. Application calls are proxied to the runtime process.
The browser cookie is namespaced so the core lab session is not forwarded.
"""

from __future__ import annotations

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from labs.authentication.compare_pages import page_for
from labs.authentication.manifest import routes_for

RUNTIMES = {
    "php": 9112,
    "node": 9113,
    "java": 9114,
    "go": 9115,
    "dotnet": 9116,
    "ruby": 9117,
}
_HTML = {"", "login", "register", "protected", "console"}


def mount(app: FastAPI) -> None:
    @app.api_route("/{runtime}", methods=["GET", "POST"])
    async def runtime_root(runtime: str, request: Request) -> Response:
        return await _dispatch(runtime, "", request)

    @app.api_route("/{runtime}/{rest:path}", methods=["GET", "POST"])
    async def runtime_rest(runtime: str, rest: str, request: Request) -> Response:
        return await _dispatch(runtime, rest, request)


async def _dispatch(runtime: str, rest: str, request: Request) -> Response:
    if runtime == "python":
        return RedirectResponse("/", status_code=307)
    if runtime not in RUNTIMES:
        return Response("unknown runtime", status_code=404, media_type="text/plain")
    accept = request.headers.get("accept", "").lower()
    if request.method == "GET" and rest in _HTML and "text/html" in accept:
        fixed_page = rest in {"", "login", "console"}
        if not fixed_page and f"/{rest}" not in routes_for(runtime):
            return Response("not found", status_code=404, media_type="text/plain")
        return HTMLResponse(page_for(runtime, rest or "home"))
    path = "/" + rest if rest else "/"
    if path not in routes_for(runtime):
        return Response("not found", status_code=404, media_type="text/plain")
    return await _proxy(runtime, path, request)


async def _proxy(runtime: str, path: str, request: Request) -> Response:
    headers = {}
    content_type = request.headers.get("content-type")
    if content_type:
        headers["content-type"] = content_type
    cookie = _backend_cookie(runtime, request.headers.get("cookie", ""))
    if cookie:
        headers["cookie"] = cookie
    url = f"http://127.0.0.1:{RUNTIMES[runtime]}{path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"
    body = await request.body()
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            upstream = await client.request(
                request.method, url, headers=headers, content=body
            )
    except httpx.HTTPError:
        return Response("runtime unavailable", status_code=502, media_type="text/plain")
    response = Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type"),
    )
    rewritten = _browser_cookie(runtime, upstream.headers.get("set-cookie", ""))
    if rewritten:
        response.headers["set-cookie"] = rewritten
    return response


def _backend_cookie(runtime: str, header: str) -> str:
    name = f"im_{runtime}_session"
    for part in header.split(";"):
        piece = part.strip()
        if piece.startswith(name + "="):
            return "session=" + piece.split("=", 1)[1]
    return ""


def _browser_cookie(runtime: str, header: str) -> str:
    if not header.lower().startswith("session="):
        return ""
    token = header.split(";", 1)[0].split("=", 1)[1]
    return f"im_{runtime}_session={token}; Path=/{runtime}"

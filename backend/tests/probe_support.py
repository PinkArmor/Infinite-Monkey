"""Shared fakes for the behaviour-driven workflow tests: no socket is ever opened."""

import re
import threading
import time
from urllib.parse import parse_qsl

import httpx

from labs import sql_injection as lab

TERMINAL = {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}


class Recorder:
    """A mock transport that counts requests and answers through ``respond``."""

    def __init__(self, respond):
        self.respond = respond
        self.requests: list[httpx.Request] = []
        self.gate: threading.Event | None = None
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.gate is not None:
            self.gate.wait(5)
        return self.respond(request)

    @property
    def urls(self) -> list[str]:
        return [str(request.url) for request in self.requests]


def query_of(request: httpx.Request) -> dict[str, str]:
    return dict(parse_qsl(request.url.query.decode(), keep_blank_values=True))


def lab_respond(request: httpx.Request) -> httpx.Response:
    raw = request.content.decode()
    cookies = dict(
        part.strip().split("=", 1)
        for part in request.headers.get("cookie", "").split(";")
        if "=" in part
    )
    status, content_type, body = lab.respond(
        request.url.path,
        query_of(request),
        form=dict(parse_qsl(raw, keep_blank_values=True)),
        cookies=cookies,
        body=raw,
    )
    if status == 302:
        return httpx.Response(302, headers={"location": body})
    return httpx.Response(status, headers={"content-type": content_type}, text=body)


def demo_target_respond(request: httpx.Request) -> httpx.Response:
    """Same behaviour as scripts/tai_demo_target.py: an error on ANY quote."""
    product_id = query_of(request).get("productId", "")
    if "'" in product_id or '"' in product_id:
        return httpx.Response(
            500,
            headers={"content-type": "text/plain; charset=utf-8"},
            text="You have an error in your SQL syntax near productId='1'' (MySQL)",
        )
    return httpx.Response(
        200,
        headers={"content-type": "text/html; charset=utf-8"},
        text=f"<h1>Product {product_id or 'unknown'}</h1>",
    )


_JS_PAIR = re.compile(r"^(\w+)' && ([01]) && 'x$")


def nosql_respond(request: httpx.Request) -> httpx.Response:
    """A $where-style filter: this.category == '<input>' evaluated as JavaScript."""
    category = query_of(request).get("category", "")
    html = {"content-type": "text/html; charset=utf-8"}
    pair = _JS_PAIR.match(category)
    if pair:
        shown = pair.group(1) == "Gifts" and pair.group(2) == "1"
    elif "'" in category:
        return httpx.Response(
            500,
            headers={"content-type": "text/plain"},
            text="MongoServerError: SyntaxError: unterminated string literal",
        )
    else:
        shown = category == "Gifts"
    items = "<li>Gift card</li><li>Snow globe</li>" if shown else ""
    return httpx.Response(
        200, headers=html, text=f"<h1>Products</h1>\n<ul>{items}</ul>"
    )


def transaction(url: str, respond, method: str = "GET", **request_extra) -> dict:
    """A captured transaction whose response is what the fake target returns."""
    response = respond(
        httpx.Request(
            method,
            url,
            headers=request_extra.get("headers"),
            content=request_extra.get("body"),
        )
    )
    return {
        "request": {"method": method, "url": url, **{"headers": {}, **request_extra}},
        "response": {
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "body": response.text,
        },
    }


def wait_for(service, run_id: str, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        run = service.get(run_id)
        if run.state in TERMINAL:
            return run
        time.sleep(0.01)
    raise AssertionError("the preliminary run did not finish")


LAB = "http://127.0.0.1:9009"

"""Shared HTTP client and session-header policy for active injection checks."""

from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

import httpx

from app.domain.models.http_transaction import HttpRequestData
from app.services.http_normalizer import header_entries

BLOCKED_HOP_HEADERS = {
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def copy_request_headers(
    request: HttpRequestData, allowed_names: set[str] | None = None
) -> list[tuple[str, str]]:
    """Keep the captured session and request headers; let the client rebuild framing."""
    allowed = {name.lower() for name in allowed_names} if allowed_names else None
    return [
        (item.name, item.value)
        for item in header_entries(request)
        if item.name.lower() not in BLOCKED_HOP_HEADERS
        and (allowed is None or item.name.lower() in allowed)
    ]


def active_http_client(
    timeout_seconds: float, transport: httpx.BaseTransport | None = None
) -> httpx.Client:
    return httpx.Client(
        timeout=timeout_seconds,
        follow_redirects=False,
        trust_env=False,
        transport=transport,
    )


def session_headers(
    client: httpx.Client, request: HttpRequestData
) -> list[tuple[str, str]]:
    """Seed captured request cookies once, then let the client apply Set-Cookie updates."""
    headers = copy_request_headers(request)
    cookie_headers = [value for name, value in headers if name.lower() == "cookie"]
    if not cookie_headers:
        return headers
    parsed = SimpleCookie()
    try:
        parsed.load("; ".join(cookie_headers))
    except CookieError:
        return headers
    hostname = urlsplit(request.url).hostname
    if not parsed or not hostname:
        return headers
    for name, morsel in parsed.items():
        client.cookies.set(name, morsel.value, domain=hostname, path="/")
    return [(name, value) for name, value in headers if name.lower() != "cookie"]

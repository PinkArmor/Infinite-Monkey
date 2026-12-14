"""Loopback-only vulnerable/patched XXE lab.

Run with: python -m uvicorn labs.xxe:app --host 127.0.0.1 --port 9006
The vulnerable parser only permits the extension's random loopback callback URLs.
"""

import io
import os
import re
from urllib.parse import urlsplit
from xml.sax import SAXException, make_parser
from xml.sax.handler import ContentHandler, EntityResolver, feature_external_ges
from xml.sax.xmlreader import InputSource

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

app = FastAPI(title="Infinite Monkey XXE Lab")
MAX_XML_BYTES = 128 * 1024
CALLBACK_BASE_URL = os.getenv("XXE_CALLBACK_BASE_URL", "http://127.0.0.1:8000").rstrip(
    "/"
)
CALLBACK_PARTS = urlsplit(CALLBACK_BASE_URL)
CALLBACK_PATH = re.compile(r"^/api/v1/xxe/active/callback/[a-f0-9]{32}$")
DTD_MARKER = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)


class _TextCollector(ContentHandler):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []

    def characters(self, content: str):
        self.parts.append(content)


class _LoopbackResolver(EntityResolver):
    def resolveEntity(self, public_id, system_id):
        parts = urlsplit(system_id or "")
        if (
            parts.scheme != CALLBACK_PARTS.scheme
            or parts.hostname != CALLBACK_PARTS.hostname
            or parts.port != CALLBACK_PARTS.port
            or not CALLBACK_PATH.fullmatch(parts.path)
            or parts.query
            or parts.fragment
        ):
            raise SAXException(
                "External entity URL is outside the loopback callback allowlist"
            )
        with httpx.Client(timeout=2, follow_redirects=False, trust_env=False) as client:
            response = client.get(system_id)
        if response.status_code != 200:
            raise SAXException("Loopback callback was not accepted")
        source = InputSource(system_id)
        source.setByteStream(io.BytesIO(response.content))
        return source


def _parse(xml: bytes, allow_external: bool) -> str:
    parser = make_parser()
    parser.setFeature(feature_external_ges, allow_external)
    parser.setEntityResolver(
        _LoopbackResolver() if allow_external else EntityResolver()
    )
    collector = _TextCollector()
    parser.setContentHandler(collector)
    parser.parse(io.BytesIO(xml))
    return "".join(collector.parts)


async def _body(request: Request) -> bytes:
    body = await request.body()
    if len(body) > MAX_XML_BYTES:
        raise ValueError("XML body exceeds 128 KiB")
    return body


@app.post("/vulnerable/xml")
async def vulnerable_xml(request: Request):
    try:
        parsed = _parse(await _body(request), allow_external=True)
    except (ValueError, SAXException, httpx.HTTPError) as exc:
        return PlainTextResponse(f"XML rejected: {type(exc).__name__}", status_code=400)
    return PlainTextResponse(parsed)


@app.post("/patched/xml")
async def patched_xml(request: Request):
    try:
        body = await _body(request)
        if DTD_MARKER.search(body.decode("utf-8", errors="replace")):
            return PlainTextResponse("DOCTYPE is disabled", status_code=400)
        parsed = _parse(body, allow_external=False)
    except (ValueError, SAXException) as exc:
        return PlainTextResponse(f"XML rejected: {type(exc).__name__}", status_code=400)
    return PlainTextResponse(parsed)

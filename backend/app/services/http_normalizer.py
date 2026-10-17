import json
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.http_transaction import (
    HeaderEntry,
    HttpRequestData,
    HttpResponseData,
    HttpTransaction,
)
from app.domain.models.normalized_http_transaction import (
    InputLocation,
    NormalizedHttpTransaction,
    NormalizedInput,
)


class _ObjectPairs(list):
    """Distinguish JSON objects (including duplicate keys) from arrays."""


def header_entries(message: HttpRequestData | HttpResponseData) -> list[HeaderEntry]:
    # An explicit empty list is authoritative too. Never merge with the lossy map.
    if message.header_entries is not None:
        return list(message.header_entries)
    return [HeaderEntry(name=k, value=v) for k, v in message.headers.items()]


def media_type(headers: list[HeaderEntry]) -> str:
    values = {
        h.value.split(";", 1)[0].strip().lower()
        for h in headers
        if h.name.lower() == "content-type"
    }
    return next(iter(values)) if len(values) == 1 else ""


class HttpNormalizer:
    """Decode transport syntax once; retain order, duplicates and input origin."""

    def __init__(self, max_inputs: int = 2048, max_body_chars: int = 1_000_000):
        if max_inputs < 1 or max_body_chars < 1:
            raise ValueError("Normalizer limits must be positive")
        self.max_inputs = max_inputs
        self.max_body_chars = max_body_chars

    def normalize(
        self, transaction: HttpTransaction | BugTriageRequest
    ) -> NormalizedHttpTransaction:
        request = transaction.request
        inputs: list[NormalizedInput] = []
        warnings: list[str] = []
        counts: Counter = Counter()

        def warn(message: str):
            if message not in warnings:
                warnings.append(message)

        def add(name, value, location, path=None):
            if len(inputs) >= self.max_inputs:
                warn("Input limit reached; input enumeration is incomplete.")
                return
            key = (location, name.lower() if location == InputLocation.HEADER else name)
            counts[key] += 1
            inputs.append(NormalizedInput(name, value, location, counts[key], path))

        def pairs(raw, location):
            try:
                values = parse_qsl(
                    raw,
                    keep_blank_values=True,
                    errors="strict",
                    max_num_fields=self.max_inputs,
                )
            except (ValueError, UnicodeError):
                warn(f"Cannot decode {location} inputs or field limit exceeded.")
                return
            for name, value in values:
                add(name, value, location)

        try:
            url = urlsplit(request.url)
            pairs(url.query, InputLocation.QUERY)
            for index, segment in enumerate(url.path.split("/")):
                if segment:
                    add(
                        str(index),
                        unquote(segment, errors="strict"),
                        InputLocation.PATH,
                        f"/segments/{index}",
                    )
        except (ValueError, UnicodeError):
            warn("Cannot decode URL/path inputs.")

        headers = header_entries(request)
        for header in headers:
            add(header.name, header.value, InputLocation.HEADER)
            if header.name.lower() == "cookie":
                for part in header.value.split(";"):
                    name, separator, value = part.strip().partition("=")
                    if separator and name:
                        # Cookies are not URL-encoded by the HTTP cookie grammar.
                        add(name.strip(), value, InputLocation.COOKIE)

        def walk(value, path="$", name="$", depth=0):
            if depth > 64:
                warn("JSON depth limit reached; input enumeration is incomplete.")
                return
            if len(inputs) >= self.max_inputs:
                warn("Input limit reached; input enumeration is incomplete.")
                return
            if isinstance(value, _ObjectPairs):
                for key, child in value:
                    walk(
                        child,
                        f"{path}[{json.dumps(key, ensure_ascii=False)}]",
                        key,
                        depth + 1,
                    )
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, f"{path}[{index}]", str(index), depth + 1)
            else:
                text = value if isinstance(value, str) else json.dumps(value)
                add(name, text, InputLocation.JSON, path)

        body = request.body or ""
        content_type = media_type(headers)
        if len(body) > self.max_body_chars:
            warn("Request body limit exceeded; body inputs were not parsed.")
        elif body and content_type == "application/x-www-form-urlencoded":
            pairs(body, InputLocation.FORM)
        elif body and (
            content_type == "application/json" or content_type.endswith("+json")
        ):
            try:

                def invalid_constant(_):
                    raise ValueError("Non-JSON number")

                walk(
                    json.loads(
                        body,
                        object_pairs_hook=_ObjectPairs,
                        parse_constant=invalid_constant,
                        parse_int=str,
                        parse_float=str,
                    )
                )
            except (ValueError, RecursionError):
                warn("Malformed or excessively nested JSON; body inputs unavailable.")
        elif body:
            warn("Unsupported or ambiguous request media type; body inputs not parsed.")

        # Compatibility with old producers supplying only the flat parameter map.
        # Never invent a location or overwrite reconstructed duplicate parameters.
        known = {
            item.name
            for item in inputs
            if item.location
            not in {
                InputLocation.HEADER,
                InputLocation.PATH,
            }
        }
        for name, value in request.parameters.items():
            if name not in known:
                add(name, value, InputLocation.UNKNOWN)
                warn("Legacy parameters have unknown origin; duplicates may be lost.")

        response_headers = (
            header_entries(transaction.response)
            if transaction.response is not None
            else []
        )
        response_type = media_type(response_headers)
        if not response_type and any(
            h.name.lower() == "content-type" for h in response_headers
        ):
            warn("Ambiguous or empty response Content-Type; HTML context unavailable.")
        return NormalizedHttpTransaction(
            method=request.method,
            url=request.url,
            inputs=inputs,
            response_status=(
                transaction.response.status_code
                if transaction.response is not None
                else None
            ),
            response_headers=response_headers,
            response_body=(transaction.response.body or "")
            if transaction.response
            else "",
            content_type=response_type,
            warnings=warnings,
        )

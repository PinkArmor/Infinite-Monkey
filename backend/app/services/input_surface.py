"""Input Surface Mapper: where a captured request takes input, and how to replace one value.

Mapping sends nothing. ``mutate`` and its two variants return the request with exactly one
input changed; every other part of the request is carried over from the capture.
"""

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from app.domain.models.http_transaction import HttpRequestData
from app.domain.models.preliminary import ProbeProfile, TestableInput
from app.services.active_http_transport import copy_request_headers
from app.services.http_normalizer import header_entries

MAX_INPUTS = 100
PREVIEW_CHARS = 80
TESTABLE_HEADERS = (
    "user-agent",
    "referer",
    "origin",
    "x-forwarded-for",
    "x-forwarded-host",
)
ANTI_FORGERY_NAME = re.compile(
    r"csrf|xsrf|token|nonce|captcha|signature|viewstate", re.IGNORECASE
)
SENSITIVE_NAME = re.compile(
    r"pass(?:word|wd)?|secret|token|sess(?:ion)?|^sid$|authorization|"
    r"api[-_]?key|jwt|credential",
    re.IGNORECASE,
)
UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
LONG_HEX = re.compile(r"^(?=.*\d)[0-9a-f]{8,}$", re.IGNORECASE)
JWT = re.compile(r"^eyJ[\w-]+\.[\w-]+\.[\w-]*$")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?\S*)?$")
XML_LEAF = re.compile(r"<([A-Za-z_][\w.:-]*)(?:\s[^<>]*)?>([^<>]+)</\1\s*>")
COOKIE_UNSAFE = re.compile(r"[;,\x00-\x1f\x7f]")
SUGGESTED_LOCATIONS = frozenset({"query", "form", "json", "xml"})
# Alternate wire encodings that the body parser undoes before the application sees the
# value; a filter matching on the raw request text does not.
ENCODINGS = {"xml": "entities", "json": "unicode"}

PROFILES: tuple[ProbeProfile, ...] = (
    ProbeProfile(
        profile_id="reflection",
        label="Unique marker",
        purpose="Checks whether the value comes back in the response.",
        max_requests_per_input=1,
        default=True,
    ),
    ProbeProfile(
        profile_id="special_characters",
        label="Character handling",
        purpose=(
            "Sends one composite string of special characters; when the response "
            "reacts, splits it into quote, markup and expression groups."
        ),
        max_requests_per_input=4,
        default=True,
    ),
    ProbeProfile(
        profile_id="type_validation",
        label="Type validation",
        purpose="Sends a value of the wrong type for the detected data type.",
        max_requests_per_input=2,
        default=True,
    ),
    ProbeProfile(
        profile_id="encoding",
        label="Encoding handling",
        purpose="Sends a double-URL-encoded marker to see whether it is decoded twice.",
        max_requests_per_input=1,
        default=False,
    ),
    ProbeProfile(
        profile_id="boundary",
        label="Input boundary",
        purpose="Sends an empty value and a 2,000-character value.",
        max_requests_per_input=2,
        default=False,
    ),
)
PROFILE_ORDER = tuple(profile.profile_id for profile in PROFILES)


class InputSurfaceError(Exception):
    """The selected input cannot be found or replaced in this request."""


@dataclass(frozen=True)
class SurfaceInput:
    """One input of the request and what is needed to replace its value."""

    input_id: str
    location: str
    name: str
    value: str
    occurrence: int
    testable: bool
    suggested: bool
    note: str | None = None
    # query/form: index of the pair; path: index among non-empty segments;
    # cookie: index of the cookie pair; xml: index of the leaf element; json: pointer
    # tokens.
    index: int = -1
    pointer: tuple[str | int, ...] = ()

    @property
    def sensitive(self) -> bool:
        return bool(SENSITIVE_NAME.search(self.name))

    def to_model(self) -> TestableInput:
        preview = self.value[:PREVIEW_CHARS]
        if self.sensitive and self.value:
            preview = "•" * 6
        return TestableInput(
            input_id=self.input_id,
            location=self.location,
            name=self.name,
            value_preview=preview,
            data_type=detect_type(self.value),
            occurrence=self.occurrence,
            testable=self.testable,
            suggested=self.suggested,
            note=self.note,
        )


@dataclass(frozen=True)
class MutatedRequest:
    method: str
    url: str
    headers: list[tuple[str, str]]
    body: str | None

    @property
    def request_line(self) -> str:
        split = urlsplit(self.url)
        target = split.path or "/"
        if split.query:
            target += "?" + split.query
        return f"{self.method.upper()} {target}"


def detect_type(value: str) -> str:
    """Lexical data type of a value; ``string`` when nothing more specific matches."""
    text = value.strip()
    if not text:
        return "empty"
    if re.fullmatch(r"[+-]?\d+", text):
        return "integer"
    if re.fullmatch(r"[+-]?\d+\.\d+", text):
        return "decimal"
    if text.lower() in {"true", "false"}:
        return "boolean"
    if UUID.match(text):
        return "uuid"
    if JWT.match(text):
        return "jwt"
    if EMAIL.match(text):
        return "email"
    if re.match(r"^https?://", text, re.IGNORECASE):
        return "url"
    if DATE.match(text):
        return "date"
    if text[0] in "{[":
        try:
            json.loads(text)
        except ValueError:
            return "string"
        return "json"
    return "string"


def _content_type(request: HttpRequestData) -> str:
    for entry in header_entries(request):
        if entry.name.lower() == "content-type":
            return entry.value.split(";", 1)[0].strip().lower()
    return ""


def body_kind(request: HttpRequestData) -> str:
    """``json``, ``form``, ``xml`` or ``""`` for a body no mapper understands."""
    body = (request.body or "").strip()
    if not body:
        return ""
    content_type = _content_type(request)
    if "json" in content_type or (not content_type and body[0] in "{["):
        return "json"
    if "xml" in content_type or body.startswith("<?xml"):
        return "xml"
    if "x-www-form-urlencoded" in content_type:
        return "form"
    if body[0] == "<" and not re.match(r"<(?:!doctype\s+html|html)\b", body, re.I):
        return "xml" if not content_type else ""
    if not content_type and "=" in body and "\n" not in body:
        return "form"
    return ""


def _pointer_text(tokens: tuple[str | int, ...]) -> str:
    return "".join(
        "/" + str(token).replace("~", "~0").replace("/", "~1") for token in tokens
    )


def _json_leaves(value, tokens: tuple[str | int, ...], depth: int = 0):
    if depth > 32:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _json_leaves(child, tokens + (key,), depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _json_leaves(child, tokens + (index,), depth + 1)
    elif isinstance(value, bool) or value is None:
        return
    elif isinstance(value, (str, int, float)):
        yield tokens, value


def _value_like_segment(raw: str) -> bool:
    decoded = unquote(raw)
    return (
        decoded != raw
        or decoded.isdigit()
        or bool(UUID.match(decoded))
        or bool(LONG_HEX.match(decoded))
    )


def _cookie_pairs(request: HttpRequestData) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in header_entries(request):
        if entry.name.lower() != "cookie":
            continue
        for part in entry.value.split(";"):
            if "=" not in part:
                continue
            name, value = part.split("=", 1)
            if name.strip():
                pairs.append((name.strip(), value.strip()))
    return pairs


def map_inputs(request: HttpRequestData) -> tuple[list[SurfaceInput], list[str]]:
    """Every input of the request, in a stable order, plus mapping limitations."""
    found: list[SurfaceInput] = []
    limitations: list[str] = []
    counts: dict[tuple[str, str], int] = {}

    def add(location: str, name: str, value: str, **extra) -> None:
        key = (location, name)
        counts[key] = counts.get(key, 0) + 1
        occurrence = counts[key]
        testable = extra.pop("testable", True)
        suggested = (
            testable
            and location in SUGGESTED_LOCATIONS
            and not ANTI_FORGERY_NAME.search(name)
        )
        found.append(
            SurfaceInput(
                input_id=f"{location}:{name}:{occurrence}",
                location=location,
                name=name,
                value=value,
                occurrence=occurrence,
                testable=testable,
                suggested=suggested,
                **extra,
            )
        )

    try:
        split = urlsplit(request.url)
    except ValueError:
        return [], ["The request URL could not be parsed."]

    for index, (name, value) in enumerate(
        parse_qsl(split.query, keep_blank_values=True)
    ):
        add("query", name, value, index=index)

    segments = [segment for segment in split.path.split("/") if segment]
    for index, segment in enumerate(segments):
        if _value_like_segment(segment):
            add("path", str(index), unquote(segment), index=index)

    kind = body_kind(request)
    body = request.body or ""
    if kind == "form":
        for index, (name, value) in enumerate(parse_qsl(body, keep_blank_values=True)):
            add("form", name, value, index=index)
    elif kind == "json":
        try:
            root = json.loads(body)
        except (ValueError, RecursionError):
            limitations.append(
                "The JSON body could not be parsed; no JSON input is listed."
            )
        else:
            for tokens, value in _json_leaves(root, ()):
                add("json", _pointer_text(tokens), str(value), pointer=tokens)
    elif kind == "xml":
        for index, match in enumerate(XML_LEAF.finditer(body)):
            add("xml", match.group(1), match.group(2).strip(), index=index)
    elif body.strip():
        limitations.append(
            "The request body is neither urlencoded form data, JSON nor XML; "
            "its inputs are not listed."
        )

    for index, (name, value) in enumerate(_cookie_pairs(request)):
        add("cookie", name, value, index=index)

    for entry in header_entries(request):
        if entry.name.lower() in TESTABLE_HEADERS:
            add("header", entry.name, entry.value)

    if len(found) > MAX_INPUTS:
        limitations.append(
            f"The request has {len(found)} inputs; only the first {MAX_INPUTS} are listed."
        )
        found = found[:MAX_INPUTS]
    return found, limitations


def _set_json_leaf(root, tokens: tuple[str | int, ...], new_value: str):
    if not tokens:
        raise InputSurfaceError("The JSON input has no location.")
    node = root
    for token in tokens[:-1]:
        try:
            node = node[token]
        except (KeyError, IndexError, TypeError):
            raise InputSurfaceError("The JSON input was not found.") from None
    last = tokens[-1]
    try:
        node[last]
    except (KeyError, IndexError, TypeError):
        raise InputSurfaceError("The JSON input was not found.") from None
    node[last] = new_value


def _cookie_value(value: str) -> str:
    # Only what would break the Cookie header syntax is escaped; spaces, quotes,
    # angle brackets and braces travel as typed so the probe reaches the application
    # whether or not it percent-decodes cookie values.
    return COOKIE_UNSAFE.sub(lambda match: quote(match.group(0), safe=""), value)


def _xml_text(value: str, encoding: str | None) -> str:
    if encoding == "entities":
        return "".join(f"&#x{ord(char):x};" for char in value)
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _json_text(root, encoding: str | None, value: str) -> str:
    """The JSON body; with ``unicode`` the replaced string travels as \\uXXXX escapes."""
    if encoding != "unicode":
        return json.dumps(root, ensure_ascii=False, separators=(",", ":"))
    marker = "\x00replaced\x00"
    text = json.dumps(root, ensure_ascii=False, separators=(",", ":"))
    escaped = "".join(
        f"\\u{ord(char):04x}" if ord(char) < 0x10000 else json.dumps(char)[1:-1]
        for char in value
    )
    return text.replace(json.dumps(marker), f'"{escaped}"', 1)


def mutate(
    request: HttpRequestData,
    target: SurfaceInput,
    new_value: str,
    encoding: str | None = None,
) -> MutatedRequest:
    """The captured request with ``target`` set to ``new_value`` and nothing else changed.

    ``encoding`` is one of ``ENCODINGS`` for the target's location, or None for the plain
    form.
    """
    if not target.testable:
        raise InputSurfaceError("This input cannot be replaced.")
    if encoding is not None and ENCODINGS.get(target.location) != encoding:
        raise InputSurfaceError("This input has no such encoding.")
    url = request.url
    body = request.body
    headers = copy_request_headers(request)
    split = urlsplit(url)

    if target.location == "query":
        pairs = parse_qsl(split.query, keep_blank_values=True)
        if not 0 <= target.index < len(pairs) or pairs[target.index][0] != target.name:
            raise InputSurfaceError("The query input was not found.")
        pairs[target.index] = (target.name, new_value)
        url = urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs), ""))
    elif target.location == "path":
        parts = split.path.split("/")
        positions = [position for position, part in enumerate(parts) if part]
        if not 0 <= target.index < len(positions):
            raise InputSurfaceError("The path input was not found.")
        parts[positions[target.index]] = quote(new_value, safe="")
        url = urlunsplit((split.scheme, split.netloc, "/".join(parts), split.query, ""))
    elif target.location == "form":
        pairs = parse_qsl(body or "", keep_blank_values=True)
        if not 0 <= target.index < len(pairs) or pairs[target.index][0] != target.name:
            raise InputSurfaceError("The form input was not found.")
        pairs[target.index] = (target.name, new_value)
        body = urlencode(pairs)
    elif target.location == "json":
        try:
            root = json.loads(body or "")
        except (ValueError, RecursionError):
            raise InputSurfaceError("The JSON body could not be parsed.") from None
        marker = "\x00replaced\x00"
        _set_json_leaf(
            root, target.pointer, marker if encoding == "unicode" else new_value
        )
        body = _json_text(root, encoding, new_value)
    elif target.location == "xml":
        leaves = list(XML_LEAF.finditer(body or ""))
        if not 0 <= target.index < len(leaves) or (
            leaves[target.index].group(1) != target.name
        ):
            raise InputSurfaceError("The XML input was not found.")
        start, end = leaves[target.index].span(2)
        body = body[:start] + _xml_text(new_value, encoding) + body[end:]
    elif target.location == "cookie":
        pairs = _cookie_pairs(request)
        if not 0 <= target.index < len(pairs) or pairs[target.index][0] != target.name:
            raise InputSurfaceError("The cookie input was not found.")
        pairs[target.index] = (target.name, _cookie_value(new_value))
        cookie = "; ".join(f"{name}={value}" for name, value in pairs)
        rebuilt: list[tuple[str, str]] = []
        placed = False
        for name, value in headers:
            if name.lower() != "cookie":
                rebuilt.append((name, value))
            elif not placed:
                rebuilt.append((name, cookie))
                placed = True
        headers = rebuilt
    elif target.location == "header":
        clean = re.sub(r"[\r\n\x00]+", " ", new_value)
        replaced = False
        rebuilt = []
        for name, value in headers:
            if name == target.name and not replaced:
                rebuilt.append((name, clean))
                replaced = True
            else:
                rebuilt.append((name, value))
        if not replaced:
            raise InputSurfaceError("The header input was not found.")
        headers = rebuilt
    else:
        raise InputSurfaceError("This input location cannot be replaced.")

    if split.fragment and target.location not in {"query", "path"}:
        url = urlunsplit((split.scheme, split.netloc, split.path, split.query, ""))
    return MutatedRequest(request.method, url, headers, body)


def mutate_json_value(
    request: HttpRequestData, target: SurfaceInput, new_value: object
) -> MutatedRequest:
    """A JSON leaf replaced by any JSON value, e.g. the object ``{"$ne": "x"}``."""
    if target.location != "json" or not target.testable:
        raise InputSurfaceError("Only a JSON input can take a JSON value.")
    try:
        root = json.loads(request.body or "")
    except (ValueError, RecursionError):
        raise InputSurfaceError("The JSON body could not be parsed.") from None
    _set_json_leaf(root, target.pointer, new_value)
    body = json.dumps(root, ensure_ascii=False, separators=(",", ":"))
    plain = original(request)
    return MutatedRequest(plain.method, plain.url, plain.headers, body)


def mutate_name(
    request: HttpRequestData, target: SurfaceInput, new_name: str, new_value: str
) -> MutatedRequest:
    """A query or form pair with its name replaced too, e.g. ``user[$ne]=x``."""
    if target.location not in {"query", "form"} or not target.testable:
        raise InputSurfaceError("Only a query or form input can be renamed.")
    split = urlsplit(request.url)
    source = split.query if target.location == "query" else request.body or ""
    pairs = parse_qsl(source, keep_blank_values=True)
    if not 0 <= target.index < len(pairs) or pairs[target.index][0] != target.name:
        raise InputSurfaceError("The input was not found.")
    pairs[target.index] = (new_name, new_value)
    plain = original(request)
    if target.location == "form":
        return MutatedRequest(plain.method, plain.url, plain.headers, urlencode(pairs))
    url = urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs), ""))
    return MutatedRequest(plain.method, url, plain.headers, plain.body)


def original(request: HttpRequestData) -> MutatedRequest:
    """The captured request unchanged, for a baseline."""
    split = urlsplit(request.url)
    url = urlunsplit((split.scheme, split.netloc, split.path, split.query, ""))
    return MutatedRequest(
        request.method, url, copy_request_headers(request), request.body
    )


def validate_target(url: str) -> bool:
    """HTTP or HTTPS, a host, and no embedded credentials."""
    try:
        split = urlsplit(url)
        return (
            split.scheme.lower() in {"http", "https"}
            and bool(split.hostname)
            and not split.username
            and not split.password
        )
    except ValueError:
        return False

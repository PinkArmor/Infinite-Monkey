"""Mask credentials and session secrets before HTTP data leaves the backend.

Used for every LLM prompt. Redaction is by field name (password, token, otp,
session, ...) across headers, URL query, JSON/form bodies, HTML hidden inputs and
``name=value`` text; values are replaced with ``[redacted]``. One-time codes and
tokens keep their shape (``[redacted:6 digits]``) so the model can still judge
code length or token entropy without seeing the value.
"""

import json
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

REDACTED = "[redacted]"
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}
SENSITIVE_NAME = re.compile(
    r"pass|pwd|secret|token|api[-_]?key|otp|session|sess[-_]?id|^sid$|jwt|"
    r"credential|private[-_]?key|(?:^|[-_])code$|auth",
    re.IGNORECASE,
)
# Names whose value length/charset matters for analysis (OTP length, token entropy).
SHAPE_NAME = re.compile(r"otp|code|token|nonce|reset|verif", re.IGNORECASE)
SENSITIVE_PASSWORD = re.compile(r"pass|pwd|secret|private", re.IGNORECASE)
TOKEN_SUFFIX = re.compile(r"(?:otp|code|token|nonce)$", re.IGNORECASE)
_NAME = r"[\w\-.\[\]$]+"
# key=value in free text, form-like strings and evidence descriptions.
_PAIR = re.compile(rf"({_NAME})=([^&\s;\"'<>]*)")
# "key": "value" / 'key': value in non-JSON text (e.g. JS, broken JSON).
_QUOTED_PAIR = re.compile(rf"([\"'])({_NAME})\1(\s*:\s*)([\"'])(.*?)\4")
# <input name="token" value="..."> in either attribute order.
_HIDDEN_INPUT = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(r"\b(name|value)\s*=\s*([\"'])(.*?)\2", re.IGNORECASE)


def is_sensitive(name: str) -> bool:
    return bool(SENSITIVE_NAME.search(name))


def mask(name: str, value: object) -> str:
    """Replacement for a sensitive value; codes and tokens keep only their shape."""
    text = str(value)
    if text.startswith("[redacted"):
        return text  # already masked; keeps redaction idempotent
    shaped = SHAPE_NAME.search(name) and (
        not SENSITIVE_PASSWORD.search(name) or TOKEN_SUFFIX.search(name)
    )
    if not text or not shaped:
        return REDACTED
    kind = "digits" if text.isdigit() else "chars"
    return f"[redacted:{len(text)} {kind}]"


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: REDACTED if k.lower() in SENSITIVE_HEADERS or is_sensitive(k) else v
        for k, v in headers.items()
    }


def redact_mapping(values: dict[str, str]) -> dict[str, str]:
    return {k: mask(k, v) if is_sensitive(k) else v for k, v in values.items()}


def redact_tree(value: object) -> object:
    """Recursively mask JSON-like data by key name."""
    if isinstance(value, dict):
        return {
            k: mask(str(k), v)
            if is_sensitive(str(k)) and not isinstance(v, (dict, list))
            else REDACTED
            if is_sensitive(str(k))
            else redact_tree(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_tree(v) for v in value]
    return value


def redact_url(url: str) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return url
    query = parse_qsl(parts.query, keep_blank_values=True)
    masked = [(k, mask(k, v) if is_sensitive(k) else v) for k, v in query]
    query_text = urlencode(masked, safe="[]$: ", quote_via=quote)
    return urlunsplit(parts._replace(query=query_text))


def _redact_input_tag(match: re.Match[str]) -> str:
    tag = match.group(0)
    attrs = {m.group(1).lower(): m.group(3) for m in _ATTR.finditer(tag)}
    name = attrs.get("name", "")
    if not is_sensitive(name):
        return tag
    return _ATTR.sub(
        lambda m: f"{m.group(1)}={m.group(2)}{mask(name, m.group(3))}{m.group(2)}"
        if m.group(1).lower() == "value"
        else m.group(0),
        tag,
    )


def redact_text(text: str) -> str:
    """Mask sensitive ``name=value`` / ``"name": "value"`` / hidden inputs."""
    text = _HIDDEN_INPUT.sub(_redact_input_tag, text)
    text = _QUOTED_PAIR.sub(
        lambda m: m.group(0)
        if not is_sensitive(m.group(2))
        else f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}"
        f"{m.group(4)}{mask(m.group(2), m.group(5))}{m.group(4)}",
        text,
    )
    return _PAIR.sub(
        lambda m: f"{m.group(1)}={mask(m.group(1), m.group(2))}"
        if is_sensitive(m.group(1))
        else m.group(0),
        text,
    )


def redact_body(body: str | None) -> str | None:
    """JSON bodies are masked structurally; anything else textually."""
    if not body:
        return body
    if body.lstrip()[:1] in {"{", "["}:
        try:
            return json.dumps(redact_tree(json.loads(body)))
        except ValueError:
            pass
    return redact_text(body)


def redact_features(value: object) -> object:
    """Mask feature records: ``{"name", "value"}`` inputs and marker excerpts
    whose ``location`` ends in a sensitive field; other strings textually."""
    if isinstance(value, dict):
        redacted = {k: redact_features(v) for k, v in value.items()}
        name = str(value.get("name", ""))
        if is_sensitive(name) and "value" in value:
            redacted["value"] = mask(name, value["value"])
        location = str(value.get("location", "")).rsplit(".", 1)[-1]
        if location and is_sensitive(location) and "excerpt" in value:
            redacted["excerpt"] = REDACTED
        return redacted
    if isinstance(value, list):
        return [redact_features(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value

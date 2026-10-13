"""Mask credentials and session secrets before HTTP data leaves the backend.

Used for every LLM prompt. Redaction is by field name (password, token, otp,
session, ...) across headers, URL query, JSON/form bodies, HTML hidden inputs and
``name=value`` text; values are replaced with ``[redacted]``.
"""

import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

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


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: REDACTED if k.lower() in SENSITIVE_HEADERS or is_sensitive(k) else v
        for k, v in headers.items()
    }


def redact_mapping(values: dict[str, str]) -> dict[str, str]:
    return {k: REDACTED if is_sensitive(k) else v for k, v in values.items()}


def redact_tree(value: object) -> object:
    """Recursively mask JSON-like data by key name."""
    if isinstance(value, dict):
        return {
            k: REDACTED if is_sensitive(str(k)) else redact_tree(v)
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
    masked = [(k, REDACTED if is_sensitive(k) else v) for k, v in query]
    return urlunsplit(parts._replace(query=urlencode(masked, safe="[]$")))


def _redact_input_tag(match: re.Match[str]) -> str:
    tag = match.group(0)
    attrs = {m.group(1).lower(): m.group(3) for m in _ATTR.finditer(tag)}
    if not is_sensitive(attrs.get("name", "")):
        return tag
    return _ATTR.sub(
        lambda m: f"{m.group(1)}={m.group(2)}{REDACTED}{m.group(2)}"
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
        f"{m.group(4)}{REDACTED}{m.group(4)}",
        text,
    )
    return _PAIR.sub(
        lambda m: f"{m.group(1)}={REDACTED}"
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
        if is_sensitive(str(value.get("name", ""))) and "value" in value:
            redacted["value"] = REDACTED
        location = str(value.get("location", "")).rsplit(".", 1)[-1]
        if location and is_sensitive(location) and "excerpt" in value:
            redacted["excerpt"] = REDACTED
        return redacted
    if isinstance(value, list):
        return [redact_features(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value

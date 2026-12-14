"""Read-only helpers over one HttpTransaction: inputs, headers, cookies, JWT."""

import base64
import binascii
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from app.domain.models.http_transaction import HttpTransaction

MAX_EXCERPT = 160
# Cookie names that carry a session or credential, as opposed to preferences.
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt", re.IGNORECASE)
# A page that asks for a password is a login form, whatever else it shows.
LOGIN_FORM = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.IGNORECASE)
# Wording of a refusal served with a success status.
DENIED_TEXT = re.compile(
    r"\b(?:access denied|forbidden|not authori[sz]ed|unauthori[sz]ed|"
    r"only available if logged in|permission denied|log ?in to continue)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class InputValue:
    """One user-controlled value and where it came from (e.g. ``query.id``)."""

    location: str
    name: str
    value: str


@dataclass(frozen=True)
class Marker:
    """A pattern match: which input or response region, which rule, what text."""

    location: str
    kind: str
    excerpt: str


def excerpt(text: str, start: int, end: int) -> str:
    left = max(0, start - 40)
    snippet = text[left : min(len(text), max(end, start) + 80)]
    return " ".join(snippet.split())[:MAX_EXCERPT]


def header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup; empty string when absent."""
    lowered = name.lower()
    return next((v for k, v in headers.items() if k.lower() == lowered), "")


def path_of(transaction: HttpTransaction) -> str:
    return urlsplit(transaction.request.url).path or "/"


def request_cookies(transaction: HttpTransaction) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in header(transaction.request.headers, "cookie").split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name:
            cookies[name] = value
    return cookies


def set_cookie_names(transaction: HttpTransaction) -> list[str]:
    """Cookie names set by the response (headers are a map: one Set-Cookie)."""
    raw = header(transaction.response.headers, "set-cookie")
    return [c.split("=", 1)[0].strip() for c in raw.split("\n") if "=" in c]


def _flatten_json(value: object, path: str, out: list[InputValue]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if str(key).startswith("$"):
                # Keep operator-style keys as one input so callers can see them.
                out.append(InputValue(child_path, str(key), json.dumps(child)))
            _flatten_json(child, child_path, out)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _flatten_json(child, f"{path}[{index}]", out)
    elif value is not None:
        name = path.rsplit(".", 1)[-1]
        out.append(
            InputValue(
                path,
                name,
                str(value).lower() if isinstance(value, bool) else str(value),
            )
        )


ROUTE_SEGMENT = re.compile(r"^[A-Za-z0-9._~-]+$")


def extract_inputs(transaction: HttpTransaction) -> list[InputValue]:
    """Collect user-controlled values from parameters, query, body and cookies."""
    request = transaction.request
    found: list[InputValue] = []
    # REST APIs carry values in the path: /rest/track-order/<id>. A payload there
    # is as injectable as one in the query string, and skipping path segments hid
    # a confirmed NoSQL injection on OWASP Juice Shop (noSqlOrdersChallenge).
    segments = [s for s in urlsplit(request.url).path.split("/") if s]
    for index, segment in enumerate(segments):
        decoded = unquote_plus(segment)
        # Keep values, drop route names: "track-order" and "5267-f6b4" are route
        # and id shapes, "' || 'a'=='a" is not.
        if decoded == segment and ROUTE_SEGMENT.match(decoded):
            continue
        found.append(
            InputValue(
                f"path.{index}", segments[index - 1] if index else "path", decoded
            )
        )
    for name, value in parse_qsl(urlsplit(request.url).query, keep_blank_values=True):
        found.append(InputValue(f"query.{name}", name, value))
    body = request.body or ""
    content_type = header(request.headers, "content-type").lower()
    if "json" in content_type or body.lstrip()[:1] in {"{", "["}:
        try:
            _flatten_json(json.loads(body), "body", found)
        except ValueError:
            pass
    elif "x-www-form-urlencoded" in content_type or (
        "=" in body and "\n" not in body.strip()
    ):
        for name, value in parse_qsl(body, keep_blank_values=True):
            found.append(InputValue(f"body.{name}", name, value))
    for name, value in request_cookies(transaction).items():
        found.append(InputValue(f"cookie.{name}", name, value))
    # Montoya parameters last: the query/body/cookie entry for the same value is
    # kept because its location says where the value travels (URL vs body).
    for name, value in request.parameters.items():
        found.append(InputValue(f"parameter.{name}", name, value))

    unique: dict[tuple[str, str], InputValue] = {}
    for item in found:
        # Montoya parameters overlap with query/body/cookies; keep the first.
        unique.setdefault((item.name, unquote_plus(item.value)), item)
    return list(unique.values())


def jwt_claims(token: str) -> dict | None:
    """Decode a JWT payload WITHOUT verifying it; None if it is not a JWT."""
    parts = token.strip().removeprefix("Bearer ").strip().split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, binascii.Error):
        return None
    return claims if isinstance(claims, dict) else None


def bearer_claims(transaction: HttpTransaction) -> dict | None:
    """Claims from the Authorization header, else from any JWT-looking cookie."""
    claims = jwt_claims(header(transaction.request.headers, "authorization"))
    if claims is not None:
        return claims
    for value in request_cookies(transaction).values():
        claims = jwt_claims(value)
        if claims is not None:
            return claims
    return None


def has_credentials(transaction: HttpTransaction) -> bool:
    headers = transaction.request.headers
    return bool(header(headers, "authorization") or header(headers, "cookie"))

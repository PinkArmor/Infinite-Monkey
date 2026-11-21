import json
import re
from urllib.parse import parse_qsl, urlsplit

from app.domain.models.http_transaction import HttpTransaction
from app.observation.secrets import _BEARER, _JWT, SecretRedactor
from app.services.http_normalizer import header_entries, media_type

_COOKIE_FLAGS = {
    "secure": "Secure",
    "httponly": "HttpOnly",
    "samesite": "SameSite",
}
_RESPONSE_LIMIT = 240
_FIELD_LIMIT = 10
_SENSITIVE_HINTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "code",
    "otp",
)
RUNTIME_PREFIXES = frozenset({"php", "node", "java", "go", "dotnet", "ruby"})
_SAFE_LITERALS = {
    "true",
    "false",
    "null",
    "0",
    "1",
    "normal",
    "persistent",
    "approved",
    "declined",
    "success",
    "error",
    "paid",
}


def build_observation_query(transaction: HttpTransaction) -> str:
    """English summary of one transaction. Secrets are the token [redacted]."""
    redactor = SecretRedactor(transaction)
    request = transaction.request
    path = urlsplit(request.url).path or "/"
    semantic_path = _normalized_path(path)
    content_type = media_type(header_entries(request)) or "absent"
    request_fields = _request_fields(transaction, content_type)
    parts = [
        f"{request.method.upper()} {path}.",
        f"Content-Type: {content_type}.",
        _body_clause(transaction, content_type),
    ]
    names = [name for name, _summary in request_fields]
    if _password_absent(semantic_path, names):
        parts.append("The password field is absent.")
    if semantic_path == "/reset-password/complete" and "token" not in names:
        parts.append("The token field is absent.")
    if "emailVerified" in names and "code" not in names:
        parts.append("The verification code field is absent.")
    if "new_email" in names and not _request_has_boolean(transaction):
        parts.append("Request boolean guard fields present: none.")
    if request_fields:
        parts.append(_fields_clause("Request fields", request_fields))
    elif (request.body or "").strip().startswith("{"):
        parts.append("Request object has no fields.")
    parts.append(f"Status {transaction.response.status_code}.")
    repeated = _repeated_session(transaction)
    if repeated:
        parts.append(repeated)
    cookie_clause = _cookie_clause(transaction)
    if cookie_clause:
        parts.append(cookie_clause)
    response_fields = _response_fields(transaction)
    if response_fields:
        parts.append(_fields_clause("Response fields", response_fields))
    response_clause = _response_clause(transaction, redactor)
    if response_clause:
        parts.append(response_clause)
    return _redact(" ".join(parts), redactor)


def _body_clause(transaction: HttpTransaction, content_type: str) -> str:
    body = (transaction.request.body or "").strip()
    names = _field_names(transaction)
    if not body and not names:
        return "Empty body."
    json_shape = body.startswith("{") or body.startswith("[")
    if json_shape and content_type == "application/x-www-form-urlencoded":
        return "Body is JSON, so the header and the body disagree."
    if json_shape or (content_type == "application/json" and not names):
        return "Body is JSON."
    if names:
        listed = "Body fields: " + ", ".join(names) + "."
        if content_type == "application/json":
            return listed + " The header and the body disagree."
        return listed
    return "Body is present."


def _field_names(transaction: HttpTransaction) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for name, _value in parse_qsl(
        transaction.request.body or "", keep_blank_values=True
    ):
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    for name in transaction.request.parameters:
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _request_fields(
    transaction: HttpTransaction, content_type: str
) -> list[tuple[str, str]]:
    body = (transaction.request.body or "").strip()
    if not body:
        return []
    if (
        body.startswith("{")
        or body.startswith("[")
        or content_type == "application/json"
    ):
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            return [
                (str(name), _value_summary(str(name), value))
                for name, value in list(payload.items())[:_FIELD_LIMIT]
            ]
    if "=" not in body and not content_type.startswith(
        "application/x-www-form-urlencoded"
    ):
        return []
    grouped: dict[str, list[str]] = {}
    for name, value in parse_qsl(body, keep_blank_values=True):
        grouped.setdefault(name, []).append(value)
    fields: list[tuple[str, str]] = []
    for name, values in list(grouped.items())[:_FIELD_LIMIT]:
        if name.endswith("[]") or len(values) > 1:
            values_text = ", ".join(
                _value_summary(name, value).removeprefix("string ") for value in values
            )
            fields.append((name, f"collection containing {values_text}"))
        else:
            fields.append((name, _value_summary(name, values[0])))
    return fields


def _response_fields(transaction: HttpTransaction) -> list[tuple[str, str]]:
    body = (transaction.response.body or "").strip()
    if not body.startswith("{"):
        return []
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    return [
        (str(name), _value_summary(str(name), value))
        for name, value in list(payload.items())[:_FIELD_LIMIT]
    ]


def _value_summary(name: str, value: object) -> str:
    if _sensitive_name(name):
        return f"{_type_name(value)} [redacted]"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return f"boolean {str(value).lower()}"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if abs(value) <= 1_000_000:
            return f"number {value}"
        return "number"
    if isinstance(value, str):
        if value.lower() in _SAFE_LITERALS or (value.isdigit() and 0 < len(value) <= 6):
            return f'string "{value}"'
        return "string"
    if isinstance(value, list):
        item_types = sorted({_type_name(item) for item in value})
        return "collection containing " + ", ".join(item_types)
    if isinstance(value, dict):
        return "object"
    return _type_name(value)


def _type_name(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "collection"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def _sensitive_name(name: str) -> bool:
    lowered = name.lower().replace("-", "_")
    return any(hint in lowered for hint in _SENSITIVE_HINTS)


def _request_has_boolean(transaction: HttpTransaction) -> bool:
    body = (transaction.request.body or "").strip()
    if not body.startswith("{"):
        return False
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict):
        return False
    return any(isinstance(value, bool) for value in payload.values())


def _fields_clause(label: str, fields: list[tuple[str, str]]) -> str:
    body = "; ".join(f"{name}: {summary}" for name, summary in fields)
    return f"{label}: {body}."


def _normalized_path(path: str) -> str:
    """Strip one lab runtime prefix. The displayed path stays unchanged."""
    if not path.startswith("/"):
        return path
    head, _, tail = path[1:].partition("/")
    if head not in RUNTIME_PREFIXES:
        return path
    return f"/{tail}" if tail else "/"


def _password_absent(path: str, names: list[str]) -> bool:
    return path == "/login" and bool(names) and "password" not in names


def _repeated_session(transaction: HttpTransaction) -> str | None:
    request_id = _cookie_value(transaction.request, "cookie")
    response_id = _cookie_value(transaction.response, "set-cookie")
    if request_id and response_id and request_id == response_id:
        return "The response repeats the request session id."
    return None


def _cookie_value(message, header_name: str) -> str | None:
    for header in header_entries(message):
        if header.name.lower() != header_name:
            continue
        pieces = (
            header.value.split(";")
            if header_name == "cookie"
            else [header.value.split(";", 1)[0]]
        )
        for piece in pieces:
            key, separator, value = piece.strip().partition("=")
            if separator and key.lower() == "session" and value.strip():
                return value.strip()
    return None


def _cookie_clause(transaction: HttpTransaction) -> str | None:
    headers = [
        header
        for header in header_entries(transaction.response)
        if header.name.lower() == "set-cookie"
    ]
    if not headers:
        return None
    found: list[str] = []
    for header in headers:
        for part in header.value.split(";")[1:]:
            name = part.split("=", 1)[0].strip().lower()
            label = _COOKIE_FLAGS.get(name)
            if label and label not in found:
                found.append(label)
    if not found:
        return "Set-Cookie attributes: none."
    return "Set-Cookie attributes: " + ", ".join(found) + "."


def _response_clause(
    transaction: HttpTransaction, redactor: SecretRedactor
) -> str | None:
    body = transaction.response.body or ""
    if not body.strip():
        return None
    text = " ".join(_redact_response_body(body, redactor).split())
    if len(text) > _RESPONSE_LIMIT:
        text = text[:_RESPONSE_LIMIT].rstrip()
    return f"Response: {text}"


def _redact(text: str, redactor: SecretRedactor) -> str:
    for secret in redactor.protected:
        if len(secret) >= 3:
            text = re.sub(
                rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])",
                "[redacted]",
                text,
            )
    text = _BEARER.sub("Bearer [redacted]", text)
    return _JWT.sub("[redacted]", text)


def _redact_response_body(body: str, redactor: SecretRedactor) -> str:
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return _redact(body, redactor)
    if not isinstance(payload, dict):
        return _redact(body, redactor)
    redacted = {
        str(name): ("[redacted]" if _sensitive_name(str(name)) else value)
        for name, value in payload.items()
    }
    return _redact(json.dumps(redacted, separators=(",", ":")), redactor)

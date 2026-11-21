import json
import re
from urllib.parse import parse_qsl, urlsplit

from app.domain.models.http_transaction import HttpTransaction

_RESOURCES = {
    "order",
    "orders",
    "document",
    "documents",
    "message",
    "messages",
    "report",
    "reports",
    "receipt",
    "receipts",
    "attachment",
    "attachments",
    "file",
    "files",
    "invoice",
    "invoices",
    "payment",
    "payments",
    "ticket",
    "tickets",
    "conversation",
    "conversations",
    "submission",
    "submissions",
    "class",
    "classes",
    "course",
    "courses",
    "task",
    "tasks",
    "profile",
    "profiles",
    "note",
    "notes",
    "alert",
    "alerts",
    "collection",
    "collections",
}
_NAMED = _RESOURCES | {
    "id",
    "user",
    "username",
    "account",
    "owner",
    "invoice",
    "file",
    "profile",
}
_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_OVERRIDE = (
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
)


def build_authorization_observation(transaction: HttpTransaction) -> str:
    request = transaction.request
    path = urlsplit(request.url).path or "/"
    content_type = _content_type(request.headers)
    parts = [
        f"{request.method.upper()} {path}.",
        f"Content-Type: {content_type}.",
    ]
    refs = path_object_references(path)
    if refs:
        listed = ", ".join(f"{value} ({kind})" for value, kind in refs)
        parts.append(f"Path object references: {listed}.")
        if any(kind == "uuid" for _value, kind in refs):
            parts.append("Object reference kind: UUID.")
        if len(refs) > 1:
            parts.append("Nested path contains multiple object references.")
            parts.append(
                "Nested object boundary: the parent and child references "
                "both require ownership checks."
            )
    query_refs, query_dupes = _query_references(request.url)
    if query_refs:
        parts.append("Object parameter: " + "; ".join(query_refs) + ".")
        parts.append("Query object references: " + "; ".join(query_refs) + ".")
        query_collections = [
            item.split("=", 1)[0]
            for item in query_refs
            if item.endswith("(collection)")
        ]
        if query_collections:
            parts.append("Collection parameters: " + ", ".join(query_collections) + ".")
    if query_dupes:
        parts.append("Duplicate parameter names: " + ", ".join(query_dupes) + ".")
    body_refs, duplicate, collection = _body_references(
        request.body or "", content_type
    )
    if body_refs:
        parts.append("Body object references: " + "; ".join(body_refs) + ".")
    if duplicate:
        names = ", ".join(name for name in duplicate if name not in query_dupes)
        if names:
            parts.append("Duplicate parameter names: " + names + ".")
    shared = _shared_query_body(request.url, request.body or "", content_type)
    shared = [
        name for name in shared if name not in query_dupes and name not in duplicate
    ]
    if shared:
        parts.append("Duplicate parameter names: " + ", ".join(shared) + ".")
    if collection:
        parts.append("Collection parameters: " + ", ".join(collection) + ".")
    overrides = _override_headers(request.headers, request.body or "", content_type)
    if overrides:
        parts.append("Method override headers: " + ", ".join(overrides) + ".")
    else:
        parts.append("Method override headers: none.")
    parts.append(f"Response status: {transaction.response.status_code}.")
    location = _header(transaction.response.headers, "location")
    if location:
        parts.append(f"Location: {location}.")
    owners = _owner_fields(transaction.response.body or "")
    if owners:
        parts.append("Response owner fields: " + "; ".join(owners) + ".")
    if location and (transaction.response.body or "").strip():
        parts.append("Response body is present with the redirect.")
    return " ".join(parts)


def has_object_boundary(observation: str) -> bool:
    text = observation.lower()
    return any(
        token in text
        for token in (
            "path object references:",
            "query object references:",
            "body object references:",
            "duplicate parameter names:",
            "collection parameters:",
            "method override headers: x-",
            "method override headers: _method",
        )
    )


def path_object_references(path: str) -> list[tuple[str, str]]:
    segments = [segment for segment in path.split("/") if segment]
    if segments and segments[0].lower() == "static":
        return []
    found: list[tuple[str, str]] = []
    for index, segment in enumerate(segments[1:], start=1):
        if segments[index - 1].lower() not in _RESOURCES:
            continue
        kind = _identifier_kind(segment)
        if kind:
            found.append((segment, kind))
    return found


def _identifier_kind(value: str) -> str | None:
    if value.isdigit():
        return "numeric"
    if _UUID.fullmatch(value):
        return "uuid"
    return None


def _collection_name(name: str) -> bool:
    return name.endswith("[]") or "[" in name


def _reference_value(name: str, value: object) -> bool:
    if not _named_reference(name):
        return False
    if not isinstance(value, str):
        return isinstance(value, int) and not isinstance(value, bool)
    return _identifier_kind(value) is not None or name == "id" or name.endswith("_id")


def _named_reference(name: str) -> bool:
    canonical = re.sub(r"[^a-z0-9]+", "_", name).strip("_").lower()
    compact = canonical.replace("_", "")
    known = {item.replace("_", "") for item in _NAMED}
    if canonical in _NAMED or compact in known:
        return True
    return canonical == "id" or canonical.endswith("_id")


def _query_references(url: str) -> tuple[list[str], list[str]]:
    lines: list[str] = []
    counts: dict[str, int] = {}
    seen: set[str] = set()
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        counts[name] = counts.get(name, 0) + 1
        if not (_reference_value(name, value) or _collection_name(name)):
            continue
        kind = "collection" if _collection_name(name) else _value_kind(value)
        line = f"{name}={_short_value(value)} ({kind})"
        if line in seen:
            continue
        seen.add(line)
        lines.append(line)
    duplicate = [name for name, count in counts.items() if count > 1]
    return lines, duplicate


def _short_value(value: object) -> str:
    text = str(value).replace("\r", "").replace("\n", " ")
    return text if len(text) <= 80 else text[:80]


def _body_references(body: str, content_type: str):
    refs: list[str] = []
    duplicate: list[str] = []
    collection: list[str] = []
    if body.strip().startswith("{") or "json" in content_type:
        try:
            payload = json.loads(body) if body.strip() else {}
        except json.JSONDecodeError:
            payload = {}
        if isinstance(payload, dict):
            for name, value in payload.items():
                if isinstance(value, list):
                    collection.append(name)
                    shown = ",".join(str(item) for item in value[:3])
                    refs.append(f"{name}={_short_value(shown)} (collection)")
                elif _reference_value(name, value):
                    refs.append(f"{name}={_short_value(value)} ({_json_kind(value)})")
        return refs, duplicate, collection
    grouped: dict[str, list[str]] = {}
    for name, value in parse_qsl(body, keep_blank_values=True):
        grouped.setdefault(name, []).append(value)
    for name, values in grouped.items():
        bare = name.replace("[]", "")
        if len(values) > 1 or _collection_name(name):
            collection.append(name)
        if len(values) > 1:
            duplicate.append(name)
        if _reference_value(bare, values[0]) or name in collection:
            kind = "collection" if name in collection else _value_kind(values[0])
            shown = ",".join(_short_value(item) for item in values[:3])
            refs.append(f"{name}={shown} ({kind})")
    return refs, duplicate, collection


def _shared_query_body(url: str, body: str, content_type: str) -> list[str]:
    if body.strip().startswith("{") or "json" in content_type:
        return []
    query_names = {
        name for name, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True)
    }
    body_names = {name for name, _value in parse_qsl(body, keep_blank_values=True)}
    return sorted(query_names & body_names)


def _override_headers(
    headers: dict[str, str], body: str, content_type: str
) -> list[str]:
    found = []
    for name, value in headers.items():
        if name.lower() in _OVERRIDE and value.strip():
            found.append(f"{name}: {value.strip()}")
    if "form" in content_type or "=" in body:
        for name, value in parse_qsl(body, keep_blank_values=True):
            if name == "_method" and value.strip():
                found.append(f"_method: {value.strip()}")
    return found


def _owner_fields(body: str) -> list[str]:
    try:
        payload = json.loads(body) if body.strip().startswith("{") else None
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    lines = []
    for name in ("owner", "owner_id", "email", "marker"):
        if name in payload:
            lines.append(f"{name}: {_json_kind(payload[name])}")
    return lines


def _json_kind(value: object) -> str:
    if isinstance(value, bool):
        return f"boolean {str(value).lower()}"
    if isinstance(value, int) and not isinstance(value, bool):
        return "numeric"
    if isinstance(value, list):
        return "collection"
    if isinstance(value, str):
        kind = _identifier_kind(value)
        return kind or "string"
    return "value"


def _value_kind(value: str) -> str:
    return _identifier_kind(value) or "string"


def _content_type(headers: dict[str, str]) -> str:
    for name, value in headers.items():
        if name.lower() == "content-type":
            return value.split(";", 1)[0].strip() or "absent"
    return "absent"


def _header(headers: dict[str, str], wanted: str) -> str:
    for name, value in headers.items():
        if name.lower() == wanted:
            return value
    return ""

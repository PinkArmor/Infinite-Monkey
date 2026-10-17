from dataclasses import dataclass, field
from enum import StrEnum

from app.domain.models.http_transaction import HeaderEntry


class InputLocation(StrEnum):
    QUERY = "query"
    FORM = "form"
    JSON = "json"
    COOKIE = "cookie"
    HEADER = "header"
    PATH = "path"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class NormalizedInput:
    name: str
    value: str
    location: InputLocation
    occurrence: int
    path: str | None = None


@dataclass
class NormalizedHttpTransaction:
    method: str
    url: str
    inputs: list[NormalizedInput]
    response_status: int | None
    response_headers: list[HeaderEntry]
    response_body: str
    content_type: str
    warnings: list[str] = field(default_factory=list)

from pydantic import BaseModel, Field


class HeaderEntry(BaseModel):
    name: str
    value: str


class HttpRequestData(BaseModel):
    method: str = Field(min_length=1)
    url: str = Field(min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    header_entries: list[HeaderEntry] | None = None
    body: str | None = None
    parameters: dict[str, str] = Field(default_factory=dict)


class HttpResponseData(BaseModel):
    status_code: int = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    header_entries: list[HeaderEntry] | None = None
    body: str | None = None


class HttpTransaction(BaseModel):
    request: HttpRequestData
    response: HttpResponseData

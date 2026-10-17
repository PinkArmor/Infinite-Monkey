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
    response_time_ms: int | None = Field(default=None, ge=0)
    time_to_first_byte_ms: int | None = Field(default=None, ge=0)
    request_sent_at: str | None = None
    response_time_source: str | None = None


class HttpTransaction(BaseModel):
    request: HttpRequestData
    response: HttpResponseData

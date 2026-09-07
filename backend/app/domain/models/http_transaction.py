from pydantic import BaseModel, Field


class HttpRequestData(BaseModel):
    method: str = Field(min_length=1)
    url: str = Field(min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    parameters: dict[str, str] = Field(default_factory=dict)


class HttpResponseData(BaseModel):
    status_code: int = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None


class HttpTransaction(BaseModel):
    request: HttpRequestData
    response: HttpResponseData

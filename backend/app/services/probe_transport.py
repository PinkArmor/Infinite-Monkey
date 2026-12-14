"""Sends one probe request and records what came back, within fixed safety limits."""

import time
from dataclasses import dataclass, field

import httpx

from app.services.active_http_transport import active_http_client
from app.services.input_surface import MutatedRequest

TIMEOUT_SECONDS = 10.0
MAX_BODY_BYTES = 256 * 1024


@dataclass
class Observed:
    """Response to one request; ``error`` is set when no response arrived."""

    status_code: int | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    length: int | None = None
    elapsed_ms: int | None = None
    truncated: bool = False
    error: str | None = None

    def header(self, name: str) -> str:
        lowered = name.lower()
        return next((v for k, v in self.headers if k.lower() == lowered), "")

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";", 1)[0].strip().lower()

    @property
    def set_cookie_names(self) -> list[str]:
        names = []
        for key, value in self.headers:
            if key.lower() == "set-cookie" and "=" in value:
                name = value.split("=", 1)[0].strip()
                if name and name not in names:
                    names.append(name)
        return names

    def header_map(self) -> dict[str, str]:
        return {key: value for key, value in self.headers}


class ProbeSender:
    """One client per run: no redirects, no proxy from the environment, no cookie carry-over."""

    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = TIMEOUT_SECONDS,
    ):
        self._client = active_http_client(timeout_seconds, transport)
        self.timeout_seconds = timeout_seconds

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ProbeSender":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def send(self, request: MutatedRequest) -> Observed:
        started = time.perf_counter()
        content = None if request.body is None else request.body.encode("utf-8")
        # The client advertises only the encodings it can decode itself.
        headers = [
            (name, value)
            for name, value in request.headers
            if name.lower() != "accept-encoding"
        ]
        try:
            with self._client.stream(
                request.method.upper(),
                request.url,
                headers=headers,
                content=content,
            ) as response:
                chunks: list[bytes] = []
                size = 0
                truncated = False
                for chunk in response.iter_bytes():
                    room = MAX_BODY_BYTES - size
                    if len(chunk) > room:
                        chunks.append(chunk[:room])
                        size = MAX_BODY_BYTES
                        truncated = True
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                raw = b"".join(chunks)
                encoding = response.encoding or "utf-8"
                try:
                    body = raw.decode(encoding, errors="replace")
                except LookupError:
                    body = raw.decode("utf-8", errors="replace")
                return Observed(
                    status_code=response.status_code,
                    headers=[(k, v) for k, v in response.headers.multi_items()],
                    body=body,
                    length=size,
                    elapsed_ms=int((time.perf_counter() - started) * 1000),
                    truncated=truncated,
                )
        except httpx.TimeoutException:
            return Observed(
                elapsed_ms=int((time.perf_counter() - started) * 1000),
                error=f"timed out after {self.timeout_seconds:g} s",
            )
        except (httpx.RequestError, ValueError) as exc:
            return Observed(
                elapsed_ms=int((time.perf_counter() - started) * 1000),
                error=f"request failed ({type(exc).__name__})",
            )
        finally:
            # Each probe stands alone: a cookie set by one response must not ride
            # along with the next request.
            self._client.cookies.clear()

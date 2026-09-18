import math
import os
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class OllamaConfig:
    base_url: str = "http://127.0.0.1:11434"
    model: str = "qwen3.5:2b"
    timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        try:
            url = httpx.URL(self.base_url)
        except (httpx.InvalidURL, TypeError) as exc:
            raise ValueError("LLM_BASE_URL must be an HTTP(S) base URL") from exc
        if (
            url.scheme not in {"http", "https"}
            or not url.host
            or url.userinfo
            or url.query
            or url.fragment
        ):
            raise ValueError(
                "LLM_BASE_URL must be HTTP(S), without credentials, query or fragment"
            )
        if not self.model.strip() or self.model != self.model.strip():
            raise ValueError(
                "LLM_MODEL must be nonempty with no surrounding whitespace"
            )
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("LLM_TIMEOUT_SECONDS must be finite and positive")

    @classmethod
    def from_env(cls) -> "OllamaConfig":
        """Read the process environment explicitly; never load .env implicitly."""
        try:
            timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "60"))
        except ValueError:
            raise ValueError("LLM_TIMEOUT_SECONDS must be a number") from None
        return cls(
            base_url=os.getenv("LLM_BASE_URL", "http://127.0.0.1:11434"),
            model=os.getenv("LLM_MODEL", "qwen3.5:2b"),
            timeout_seconds=timeout,
        )

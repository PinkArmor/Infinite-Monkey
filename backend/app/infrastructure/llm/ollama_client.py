from copy import deepcopy
from typing import Any

import httpx

from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClientError
from app.infrastructure.llm.ollama_config import OllamaConfig


class OllamaClientError(LLMClientError):
    """Transport/protocol error safe to display without raw prompts or responses."""


class OllamaTimeoutError(OllamaClientError):
    pass


class OllamaConnectionError(OllamaClientError):
    pass


class OllamaTransportError(OllamaClientError):
    pass


class OllamaHTTPError(OllamaClientError):
    def __init__(self, status_code: int):
        self.status_code = status_code
        super().__init__(f"Ollama returned HTTP {status_code}.")


class OllamaResponseError(OllamaClientError):
    pass


class OllamaOutputLimitError(OllamaResponseError):
    pass


def generation_options() -> dict[str, int]:
    """Return fresh generation settings for both the adapter and acceptance report."""
    return {"num_ctx": 4096, "num_predict": 512, "temperature": 0}


class OllamaClient(ConstrainedLLMClient):
    """One non-streaming request per generate(); return only raw response text.

    Decode the Ollama HTTP envelope, never JSON *inside* the generated text.
    No automatic retry, model download, logging of content, or Finding creation.
    """

    def __init__(
        self,
        config: OllamaConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        response_schema: dict[str, Any] | None = None,
    ):
        self.config = config
        self._transport = transport
        self.response_schema = deepcopy(response_schema)

    def generate(self, prompt: str) -> str:
        return self._generate(prompt, self.response_schema)

    def generate_with_schema(self, prompt: str, schema: dict[str, Any]) -> str:
        if not isinstance(schema, dict) or not schema:
            raise ValueError("Response schema must be a nonempty object")
        return self._generate(prompt, deepcopy(schema))

    def _generate(self, prompt: str, schema: dict[str, Any] | None) -> str:
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a nonempty string")
        try:
            # Per-call ownership keeps this first slice independent of app lifecycle.
            with httpx.Client(
                base_url=self.config.base_url.rstrip("/") + "/",
                timeout=self.config.timeout_seconds,
                trust_env=False,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                response = client.post(
                    "api/generate",
                    json={
                        "model": self.config.model,
                        "prompt": prompt,
                        "stream": False,
                        "think": False,
                        "options": generation_options(),
                        **(
                            {"format": schema}
                            if schema is not None
                            else {}
                        ),
                    },
                )
        except httpx.TimeoutException:
            raise OllamaTimeoutError("Ollama request timed out.") from None
        except httpx.ConnectError:
            raise OllamaConnectionError("Could not communicate with Ollama.") from None
        except httpx.RequestError:
            raise OllamaTransportError("Ollama transport failed.") from None
        if response.status_code != 200:
            raise OllamaHTTPError(response.status_code)
        try:
            envelope = response.json()
        except ValueError:
            raise OllamaResponseError(
                "Ollama returned invalid JSON envelope."
            ) from None
        if (
            not isinstance(envelope, dict)
            or "error" in envelope
            or envelope.get("done") is not True
            or not isinstance(envelope.get("response"), str)
            or not envelope["response"].strip()
        ):
            raise OllamaResponseError("Ollama returned no completed text response.")
        if envelope.get("done_reason") == "length":
            raise OllamaOutputLimitError("Ollama output reached its token limit.")
        return envelope["response"]

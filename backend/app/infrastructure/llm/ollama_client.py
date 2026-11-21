import logging
import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

import httpx

from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClientError
from app.infrastructure.llm.ollama_config import OllamaConfig

logger = logging.getLogger("uvicorn.error")
_DONE_REASON = re.compile(r"[A-Za-z0-9_-]{1,32}")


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


@dataclass(frozen=True)
class GenerationResult:
    text: str
    prompt_eval_count: int | None
    eval_count: int | None
    done_reason: str | None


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

    def generate_structured(
        self, prompt: str, schema: dict[str, Any]
    ) -> GenerationResult:
        """One structured call that also reports token counts. Does not log text."""
        if not isinstance(schema, dict) or not schema:
            raise ValueError("Response schema must be a nonempty object")
        envelope = self._envelope(prompt, deepcopy(schema))
        result = GenerationResult(
            text=envelope["response"],
            prompt_eval_count=_count(envelope.get("prompt_eval_count")),
            eval_count=_count(envelope.get("eval_count")),
            done_reason=_done_reason(envelope.get("done_reason")),
        )
        logger.info(
            "authentication_generate prompt_eval_count=%s eval_count=%s done_reason=%s",
            _log_count(result.prompt_eval_count),
            _log_count(result.eval_count),
            result.done_reason or "absent",
        )
        if envelope.get("done_reason") == "length":
            raise OllamaOutputLimitError("Ollama output reached its token limit.")
        return result

    def _generate(self, prompt: str, schema: dict[str, Any] | None) -> str:
        envelope = self._envelope(prompt, schema)
        if envelope.get("done_reason") == "length":
            raise OllamaOutputLimitError("Ollama output reached its token limit.")
        return envelope["response"]

    def _envelope(self, prompt: str, schema: dict[str, Any] | None) -> dict[str, Any]:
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
                        **({"format": schema} if schema is not None else {}),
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
        return envelope


def _count(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _done_reason(value: object) -> str | None:
    if isinstance(value, str) and _DONE_REASON.fullmatch(value):
        return value
    return None


def _log_count(value: int | None) -> str:
    return "absent" if value is None else str(value)

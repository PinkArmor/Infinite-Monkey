from abc import ABC, abstractmethod
from typing import Any


class LLMClientError(RuntimeError):
    """Expected provider/transport failure safe for analyzer-level translation."""


class LLMClient(ABC):
    """Model transport boundary. Implement timeouts in the concrete adapter.

    Return generated text; parsing it into Finding models belongs to the analyzer.
    Do not let model output directly execute requests or commands.
    """

    @abstractmethod
    def generate(self, prompt: str) -> str:
        """Return generated text or raise LLMClientError for provider failures."""
        raise NotImplementedError


class ConstrainedLLMClient(LLMClient):
    """Optional capability for one-call output constraints; LLMClient stays intact."""

    @abstractmethod
    def generate_with_schema(self, prompt: str, schema: dict[str, Any]) -> str:
        """Return generated text with a per-call schema, without mutating defaults."""
        raise NotImplementedError

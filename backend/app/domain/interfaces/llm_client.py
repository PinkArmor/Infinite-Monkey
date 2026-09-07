from abc import ABC, abstractmethod


class LLMClient(ABC):
    """Model transport boundary. Implement timeouts in the concrete adapter.

    Return generated text; parsing it into Finding models belongs to the analyzer.
    Do not let model output directly execute requests or commands.
    """

    @abstractmethod
    def generate(self, prompt: str) -> str:
        raise NotImplementedError

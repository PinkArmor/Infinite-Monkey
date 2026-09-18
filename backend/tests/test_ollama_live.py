import os

import pytest

from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig


@pytest.mark.skipif(
    os.getenv("OLLAMA_INTEGRATION") != "true",
    reason="Opt-in only: requires running Ollama and a locally installed model",
)
def test_real_ollama_returns_hello():
    text = OllamaClient(OllamaConfig.from_env()).generate("Return exactly: hello")
    # Whitespace only is ignored for checking; generate() returns the original text.
    assert text.strip() == "hello", (
        f"Model did not follow greeting instruction: {text!r}"
    )

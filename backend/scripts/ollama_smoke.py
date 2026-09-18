"""Run from backend/: python -m scripts.ollama_smoke. Sends only a fixed greeting."""

import time

from app.infrastructure.llm.ollama_client import OllamaClient, OllamaClientError
from app.infrastructure.llm.ollama_config import OllamaConfig


def main() -> int:
    started = time.perf_counter()
    try:
        config = OllamaConfig.from_env()
        text = OllamaClient(config).generate("Return exactly: hello")
    except (ValueError, OllamaClientError) as exc:
        print(f"FAIL {type(exc).__name__}: {exc}")
        return 1
    print(f"Model: {config.model}")
    print(f"Elapsed: {time.perf_counter() - started:.2f}s")
    print(f"Raw model text: {text!r}")
    print("Transport: PASS (completed nonempty text received)")
    if text.strip() != "hello":
        print("Exact hello: FAIL (model instruction-following; text was not repaired)")
        return 2
    print("Exact hello: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

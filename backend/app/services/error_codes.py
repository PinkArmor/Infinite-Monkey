"""Stable public failure codes, selected from typed boundary exceptions."""

from app.domain.interfaces.llm_client import LLMClientError
from app.infrastructure.analyzers.llm_analyzer import LLMAnalysisLimitError
from app.infrastructure.llm.ollama_client import (
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaOutputLimitError,
    OllamaResponseError,
    OllamaTimeoutError,
    OllamaTransportError,
)
from app.parsers.xss_structured_output_parser import (
    XssOutputError,
    XssOutputGroundingError,
    XssOutputJsonError,
    XssOutputSchemaError,
    XssOutputSizeError,
)


def error_code(exc: Exception) -> str:
    # Order matters where a specific exception extends a broader family.
    if isinstance(exc, OllamaTimeoutError):
        return "MODEL_TIMEOUT"
    if isinstance(exc, OllamaConnectionError):
        return "MODEL_UNAVAILABLE"
    if isinstance(exc, OllamaTransportError):
        return "MODEL_TRANSPORT_ERROR"
    if isinstance(exc, OllamaHTTPError):
        return "MODEL_HTTP_ERROR"
    if isinstance(exc, OllamaOutputLimitError):
        return "MODEL_OUTPUT_LIMIT"
    if isinstance(exc, OllamaResponseError):
        return "MODEL_RESPONSE_INVALID"
    if isinstance(exc, XssOutputSizeError):
        return "OUTPUT_SIZE_LIMIT"
    if isinstance(exc, XssOutputJsonError):
        return "OUTPUT_JSON_INVALID"
    if isinstance(exc, XssOutputSchemaError):
        return "OUTPUT_SCHEMA_INVALID"
    if isinstance(exc, XssOutputGroundingError):
        return "OUTPUT_GROUNDING_FAILED"
    if isinstance(exc, LLMAnalysisLimitError):
        return "ANALYSIS_LIMIT_EXCEEDED"
    if isinstance(exc, (LLMClientError, XssOutputError)):
        return "ANALYSIS_FAILED"
    return "INTERNAL_ERROR"

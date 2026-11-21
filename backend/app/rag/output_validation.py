_TEXT_LIMIT = 200
_SENTENCE_LIMIT = 240


class OutputValidationError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def require_sentence(value: object) -> str:
    if not isinstance(value, str):
        raise OutputValidationError("OUTPUT_SCHEMA_INVALID")
    text = value.strip()
    if not text or len(text) > _SENTENCE_LIMIT:
        raise OutputValidationError("OUTPUT_SCHEMA_INVALID")
    return text


def require_texts(
    value: object, *, minimum: int, maximum: int | None = None
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise OutputValidationError("OUTPUT_SCHEMA_INVALID")
    if len(value) < minimum or (maximum is not None and len(value) > maximum):
        raise OutputValidationError("OUTPUT_SCHEMA_INVALID")
    texts: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise OutputValidationError("OUTPUT_SCHEMA_INVALID")
        text = item.strip()
        if not text or len(text) > _TEXT_LIMIT:
            raise OutputValidationError("OUTPUT_SCHEMA_INVALID")
        texts.append(text)
    return tuple(texts)

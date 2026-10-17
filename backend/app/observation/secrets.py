"""Conservative deterministic redaction for the observation/preview boundary."""

import html
import json
import re
from urllib.parse import quote, quote_plus

from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.http_transaction import HttpTransaction
from app.services.http_normalizer import header_entries

_SECRET_NAME = re.compile(
    r"(?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|token|jwt|session|password|passwd|client[_-]?secret|"
    r"credential|csrf|xsrf)",
    re.IGNORECASE,
)
_POSSIBLE_NAME = re.compile(r"^(?:key|code|secret)$", re.IGNORECASE)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER = re.compile(r"(?i)\bBearer\s+[^\s\"',;<>]+")
_ASSIGNED_SECRET = re.compile(
    r"(?i)(?:\b(?:[A-Za-z0-9_]*token|api[_-]?key|password|passwd|"
    r"client[_-]?secret|secret|session(?:_id)?|jwt|csrf|xsrf)\b"
    r"\s*[\"']?\s*[:=]\s*[\"']?)([^\s\"',;<>}]+)"
)
MAX_SECRET_VARIANTS = 256
MAX_SECRET_PATTERN_CHARS = 8192


def _mask(match: re.Match[str]) -> str:
    return "*" * len(match.group(0))


def classify(name: str, value: str, location: str) -> tuple[str, str | None]:
    lower = name.lower()
    if location == "cookie" or lower in {"cookie", "set-cookie"}:
        return "SECRET", "SESSION_ID"
    if lower in {"authorization", "proxy-authorization"}:
        return "SECRET", "BEARER_TOKEN" if value.lower().startswith(
            "bearer "
        ) else "CREDENTIAL"
    if _SECRET_NAME.search(lower):
        return "SECRET", "TOKEN" if "token" in lower or "key" in lower else "CREDENTIAL"
    if _JWT.search(value) or _BEARER.search(value):
        return "SECRET", "TOKEN"
    if _POSSIBLE_NAME.fullmatch(lower):
        return "POSSIBLY_SECRET", None
    return "NORMAL", None


class SecretRedactor:
    def __init__(self, transaction: HttpTransaction | BugTriageRequest):
        from app.services.http_normalizer import HttpNormalizer

        protected: set[str] = set()
        normalized = HttpNormalizer().normalize(transaction)
        for item in normalized.inputs:
            sensitivity, _ = classify(item.name, item.value, item.location.value)
            if sensitivity != "NORMAL" and item.value:
                protected.add(item.value)
        for header in header_entries(transaction.request):
            sensitivity, _ = classify(header.name, header.value, "header")
            if sensitivity != "NORMAL" and header.value:
                protected.add(header.value)
                if header.name.lower() in {"authorization", "proxy-authorization"}:
                    _, separator, credential = header.value.partition(" ")
                    if separator and credential:
                        protected.add(credential.strip())
        for header in (
            header_entries(transaction.response)
            if transaction.response is not None
            else []
        ):
            if header.name.lower() == "set-cookie":
                cookie_pair = header.value.split(";", 1)[0]
                _, separator, cookie_value = cookie_pair.partition("=")
                if separator and cookie_value:
                    protected.add(cookie_value.strip().strip('"'))
                continue
            sensitivity, _ = classify(header.name, header.value, "header")
            if sensitivity != "NORMAL" and header.value:
                protected.add(header.value)
                if header.name.lower() in {"authorization", "proxy-authorization"}:
                    _, separator, credential = header.value.partition(" ")
                    if separator and credential:
                        protected.add(credential.strip())
        variants = set()
        for secret in protected:
            variants.update(
                {
                    secret,
                    html.escape(secret, quote=True),
                    quote(secret, safe=""),
                    quote_plus(secret, safe=""),
                    json.dumps(secret, ensure_ascii=True)[1:-1],
                }
            )
        self.protected = tuple(sorted(variants, key=lambda value: (-len(value), value)))
        self.overflow = (
            len(self.protected) > MAX_SECRET_VARIANTS
            or sum(len(value) for value in self.protected) > MAX_SECRET_PATTERN_CHARS
        )
        self.pattern = (
            re.compile("|".join(re.escape(value) for value in self.protected))
            if self.protected and not self.overflow
            else None
        )

    def mask(self, text: str) -> str:
        """Mask with equal-length characters so body offsets remain original offsets."""
        if self.overflow:
            return "*" * len(text)
        if self.pattern is not None:
            text = self.pattern.sub(_mask, text)
        text = _JWT.sub(_mask, text)
        text = _BEARER.sub(_mask, text)
        for match in reversed(list(_ASSIGNED_SECRET.finditer(text))):
            start, end = match.span(1)
            text = text[:start] + "*" * (end - start) + text[end:]
        return text

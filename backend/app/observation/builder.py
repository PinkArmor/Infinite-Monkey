from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.http_transaction import HeaderEntry, HttpTransaction
from app.observation.models import (
    BodyScan,
    BodySegment,
    ObservedCookie,
    ObservedHeader,
    ObservedInput,
    RequestObservation,
    ResponseObservation,
    TargetObservation,
)
from app.observation.secrets import SecretRedactor, classify
from app.services.http_normalizer import HttpNormalizer, header_entries, media_type

BODY_SCAN_LIMIT_CHARS = 262_144
BODY_SCAN_HEAD_CHARS = 196_608
BODY_SCAN_TAIL_CHARS = 65_536
_TEXT_MEDIA_TYPES = {
    "application/json",
    "application/javascript",
    "application/xml",
    "application/xhtml+xml",
}


def _safe_url(url: str, redactor: SecretRedactor) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port is not None else ""
        netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
        query = urlencode(
            [
                (
                    name,
                    "<REDACTED>"
                    if classify(name, value, "query")[0] != "NORMAL"
                    else redactor.mask(value),
                )
                for name, value in parse_qsl(
                    parts.query, keep_blank_values=True, max_num_fields=2048
                )
            ]
        )
        return urlunsplit(
            (parts.scheme, netloc + port, redactor.mask(parts.path), query, "")
        )
    except ValueError:
        return "<INVALID_OR_OVERSIZED_URL>"


def _headers(
    entries: list[HeaderEntry], redactor: SecretRedactor
) -> tuple[ObservedHeader, ...]:
    result = []
    for entry in entries:
        sensitivity, _ = classify(entry.name, entry.value, "header")
        result.append(
            ObservedHeader(
                name=entry.name,
                value=(
                    "<REDACTED>"
                    if sensitivity != "NORMAL"
                    else redactor.mask(entry.value)
                ),
                sensitivity=sensitivity,
                value_state="REDACTED" if sensitivity != "NORMAL" else "PRESENT",
            )
        )
    return tuple(result)


def _cookies(entries: list[HeaderEntry], response: bool) -> tuple[ObservedCookie, ...]:
    result = []
    for entry in entries:
        if response and entry.name.lower() == "set-cookie":
            name, separator, _ = entry.value.partition("=")
            if separator and name.strip():
                result.append(ObservedCookie(name.strip(), True))
        elif not response and entry.name.lower() == "cookie":
            for part in entry.value.split(";"):
                name, separator, _ = part.strip().partition("=")
                if separator and name.strip():
                    result.append(ObservedCookie(name.strip(), True))
    return tuple(result)


def _body_scan(
    body: str | None, content_type: str, redactor: SecretRedactor
) -> BodyScan:
    if body is None:
        return BodyScan(0, 0, False, "UNAVAILABLE", ())
    text_type = (
        content_type.startswith("text/")
        or content_type in _TEXT_MEDIA_TYPES
        or content_type.endswith("+json")
    )
    if body and not text_type:
        return BodyScan(len(body), 0, False, "UNSUPPORTED_MEDIA_TYPE", ())
    length = len(body)
    safe = redactor.mask(body)
    if length <= BODY_SCAN_LIMIT_CHARS:
        segments = (BodySegment(0, length, safe),) if body else ()
        return BodyScan(length, length, False, "COMPLETE", segments)
    head = BodySegment(0, BODY_SCAN_HEAD_CHARS, safe[:BODY_SCAN_HEAD_CHARS])
    tail_start = length - BODY_SCAN_TAIL_CHARS
    tail = BodySegment(tail_start, length, safe[tail_start:])
    return BodyScan(length, BODY_SCAN_LIMIT_CHARS, True, "PARTIAL", (head, tail))


class TargetObservationBuilder:
    def __init__(self, normalizer: HttpNormalizer | None = None):
        self.normalizer = normalizer or HttpNormalizer()

    def build(
        self, transaction: HttpTransaction | BugTriageRequest
    ) -> TargetObservation:
        normalized = self.normalizer.normalize(transaction)
        redactor = SecretRedactor(transaction)
        request_headers = header_entries(transaction.request)
        response_headers = (
            header_entries(transaction.response)
            if transaction.response is not None
            else []
        )
        request_type = media_type(request_headers)
        response_type = media_type(response_headers)
        warnings = list(normalized.warnings)
        if redactor.overflow:
            warnings.append("secret_redaction_budget_exceeded; text values masked")
        body = transaction.request.body
        unsupported = (
            bool(body)
            and request_type
            not in {"application/x-www-form-urlencoded", "application/json"}
            and not request_type.endswith("+json")
        )
        if unsupported:
            coverage = "UNSUPPORTED"
            warnings.append("request_body_input_extraction_not_supported")
        elif any(
            fragment in warning.lower()
            for warning in normalized.warnings
            for fragment in (
                "input limit",
                "json depth limit",
                "request body limit",
                "cannot decode",
                "malformed or excessively nested json",
                "legacy parameters",
                "not parsed",
            )
        ):
            coverage = "INCOMPLETE"
        else:
            coverage = "COMPLETE"
        inputs = []
        for item in normalized.inputs:
            sensitivity, secret_type = classify(
                item.name, item.value, item.location.value
            )
            inputs.append(
                ObservedInput(
                    name=item.name,
                    location=item.location.value.upper(),
                    occurrence=item.occurrence,
                    path=item.path,
                    value=None
                    if sensitivity != "NORMAL"
                    else redactor.mask(item.value),
                    sensitivity=sensitivity,
                    value_state="REDACTED" if sensitivity != "NORMAL" else "PRESENT",
                    secret_type=secret_type,
                    tags=(),
                )
            )
        try:
            url = urlsplit(transaction.request.url)
            scheme, host, port, path = (
                url.scheme,
                url.hostname or "",
                url.port,
                url.path,
            )
        except ValueError:
            scheme, host, port, path = "", "", None, ""
            warnings.append("request_url_could_not_be_parsed")
        scan = _body_scan(
            transaction.response.body if transaction.response is not None else None,
            response_type,
            redactor,
        )
        if scan.truncated:
            warnings.append("response_body_scan_truncated")
        if scan.status == "UNSUPPORTED_MEDIA_TYPE":
            warnings.append("response_body_scan_unsupported_media_type")
        return TargetObservation(
            request=RequestObservation(
                method=transaction.request.method,
                scheme=scheme,
                host=host,
                port=port,
                path=redactor.mask(path),
                url=_safe_url(transaction.request.url, redactor),
                headers=_headers(request_headers, redactor),
                cookies=_cookies(request_headers, False),
                inputs=tuple(inputs),
                input_coverage=coverage,
                body_media_type=request_type,
                body_media_type_state="OBSERVED" if request_type else "UNKNOWN",
                body_length_chars=len(body) if body is not None else None,
            ),
            response=ResponseObservation(
                status_code=(
                    transaction.response.status_code
                    if transaction.response is not None
                    else None
                ),
                headers=_headers(response_headers, redactor),
                cookies=_cookies(response_headers, True),
                content_type=response_type,
                content_type_state="OBSERVED" if response_type else "UNKNOWN",
                body_scan=scan,
            ),
            warnings=tuple(dict.fromkeys(warnings)),
        )

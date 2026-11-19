"""Project fingerprint conclusions without raw HTTP excerpts or secrets."""

from urllib.parse import urlsplit

from app.domain.models.http_transaction import HeaderEntry, HttpTransaction
from app.domain.models.technology_hint import TechnologyHint
from app.observation.models import TechnologyFingerprintResult

MAX_RESPONSE_TECHNOLOGIES = 32
MAX_PROMPT_TECHNOLOGIES = 8
NO_TECHNOLOGY_MESSAGE = (
    "The LLM could not identify the web technologies in use from this HTTP "
    "request and response."
)
_MAX_METADATA_VALUE = 120


def summarize_technologies(
    fingerprint: TechnologyFingerprintResult,
    *,
    limit: int = MAX_RESPONSE_TECHNOLOGIES,
    direct_only: bool = False,
) -> tuple[TechnologyHint, ...]:
    if limit < 0:
        raise ValueError("Technology summary limit must be nonnegative")
    ranked = []
    for item in fingerprint.conclusions:
        direct = any(
            provenance.type == "DIRECT_EVIDENCE" for provenance in item.provenance
        )
        if direct_only and not direct:
            continue
        ranked.append((item, direct))
    ranked.sort(
        key=lambda entry: (
            not entry[1],
            entry[0].version_state != "OBSERVED",
            entry[0].category,
            entry[0].technology,
        )
    )
    return tuple(
        TechnologyHint(
            technology=item.technology[:64],
            category=item.category,
            confidence=item.confidence,
            version=item.version,
            version_state=item.version_state,
            source="DIRECT" if direct else "DERIVED",
            evidence_rule_ids=item.evidence_rule_ids[:4],
            version_evidence_rule_ids=item.version_evidence_rule_ids[:4],
        )
        for item, direct in ranked[:limit]
    )


def summarize_http_metadata(
    transaction: HttpTransaction, *, include_no_technology_message: bool = True
) -> tuple[TechnologyHint, ...]:
    """Return safe HTTP metadata for the selected transaction."""

    request_headers = _header_pairs(
        transaction.request.header_entries, transaction.request.headers
    )
    response_headers = _header_pairs(
        transaction.response.header_entries, transaction.response.headers
    )
    request_lookup = _header_lookup(request_headers)
    response_lookup = _header_lookup(response_headers)
    url = urlsplit(transaction.request.url)

    items = []
    if include_no_technology_message:
        items.append(
            _metadata(NO_TECHNOLOGY_MESSAGE, "SUMMARY", "http.metadata.no_technology")
        )
    items.extend(
        [
            _metadata(
                f"Request method: {transaction.request.method}",
                "REQUEST",
                "http.request.method",
            ),
            _metadata(
                f"Request scheme: {url.scheme or 'unknown'}",
                "REQUEST",
                "http.request.scheme",
            ),
            _metadata(
                f"Request host: {_bounded(url.netloc or 'unknown')}",
                "REQUEST",
                "http.request.host",
            ),
            _metadata(
                f"HTTP status code: {transaction.response.status_code}",
                "RESPONSE",
                "http.response.status_code",
            ),
            _metadata(
                f"User-Agent: {_bounded(request_lookup.get('user-agent', 'not present'))}",
                "REQUEST",
                "http.request.user_agent",
            ),
            _metadata(
                f"Request Cookie header: {_cookie_summary(request_lookup.get('cookie'))}",
                "REQUEST",
                "http.request.cookie",
            ),
            _metadata(
                f"Response Set-Cookie headers: {_set_cookie_summary(response_headers)}",
                "RESPONSE",
                "http.response.set_cookie",
            ),
            _metadata(
                f"Request headers observed: {len(request_headers)}",
                "REQUEST",
                "http.request.headers.count",
            ),
            _metadata(
                f"Response headers observed: {len(response_headers)}",
                "RESPONSE",
                "http.response.headers.count",
            ),
        ]
    )
    if transaction.response.response_time_ms is not None:
        source_label = _timing_source_label(transaction.response.response_time_source)
        items.append(
            _metadata(
                f"{source_label} response time: {transaction.response.response_time_ms} ms",
                "RESPONSE",
                "http.response.time.captured",
            )
        )
    else:
        items.append(
            _metadata(
                "Response time: not captured by the selected Burp HTTP history item",
                "RESPONSE",
                "http.response.time.not_captured",
            )
        )
    if transaction.response.time_to_first_byte_ms is not None:
        source_label = _timing_source_label(transaction.response.response_time_source)
        items.append(
            _metadata(
                f"{source_label} time to first byte: "
                f"{transaction.response.time_to_first_byte_ms} ms",
                "RESPONSE",
                "http.response.time_to_first_byte.captured",
            )
        )
    if transaction.response.request_sent_at:
        items.append(
            _metadata(
                f"Request sent at: {_bounded(transaction.response.request_sent_at)}",
                "REQUEST",
                "http.request.sent_at",
            )
        )
    content_type = response_lookup.get("content-type")
    if content_type:
        items.append(
            _metadata(
                f"Response Content-Type: {_bounded(content_type)}",
                "RESPONSE",
                "http.response.content_type",
            )
        )
    server_timing = response_lookup.get("server-timing")
    if server_timing:
        items.append(
            _metadata(
                f"Server-Timing: {_bounded(server_timing)}",
                "RESPONSE",
                "http.response.server_timing",
            )
        )
    return tuple(items)


def _metadata(text: str, category: str, evidence_rule_id: str) -> TechnologyHint:
    return TechnologyHint(
        technology=text,
        category=f"HTTP_{category}_METADATA",
        confidence="INFO",
        version=None,
        version_state="NOT_APPLICABLE",
        source="HTTP_METADATA",
        evidence_rule_ids=(evidence_rule_id,),
        version_evidence_rule_ids=(),
    )


def _header_pairs(
    entries: list[HeaderEntry] | None, headers: dict[str, str]
) -> tuple[tuple[str, str], ...]:
    if entries is not None:
        return tuple((entry.name, entry.value) for entry in entries)
    return tuple(headers.items())


def _header_lookup(pairs: tuple[tuple[str, str], ...]) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in pairs:
        result.setdefault(name.lower(), value)
    return result


def _cookie_summary(value: str | None) -> str:
    if not value:
        return "not present"
    count = sum(1 for part in value.split(";") if part.strip())
    return f"present ({count} cookie{'s' if count != 1 else ''})"


def _set_cookie_summary(pairs: tuple[tuple[str, str], ...]) -> str:
    count = sum(1 for name, _ in pairs if name.lower() == "set-cookie")
    if count == 0:
        return "not present"
    return f"present ({count} header{'s' if count != 1 else ''})"


def _bounded(value: str) -> str:
    clean = " ".join(value.split())
    if len(clean) <= _MAX_METADATA_VALUE:
        return clean
    return clean[: _MAX_METADATA_VALUE - 1] + "…"


def _timing_source_label(source: str | None) -> str:
    if source == "replay_probe":
        return "Replay probe"
    if source == "captured_http_history":
        return "Captured"
    return "Observed"

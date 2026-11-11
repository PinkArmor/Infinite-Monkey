"""Evidence-first analysis across a small, explicitly labelled HTTP sequence."""

import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit

from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HeaderEntry, HttpTransaction
from app.domain.models.sequence_analysis import SequenceAnalysisRequest, SequenceItem
from app.domain.weaknesses import MFA_PRE_SESSION, VERTICAL_LOW_PRIVILEGE_ACCESS

_MFA_PATH = re.compile(r"/(?:login2|mfa|2fa|otp|two-factor|verify-code)\b", re.I)
_PROTECTED_PATH = re.compile(
    r"/(?:my-account|account|dashboard|profile|settings)\b", re.I
)
_PROTECTED_BODY = re.compile(
    r"\b(?:log\s*out|my account|dashboard|welcome back)\b", re.I
)
_ADMIN_PATH = re.compile(
    r"/(?:admin|administrator|manage|internal|staff)(?:[/-]|$)", re.I
)
_ADMIN_BODY = re.compile(
    r"\b(?:admin(?:istrator)? panel|manage users|admin dashboard)\b", re.I
)
_DENIED_BODY = re.compile(
    r"\b(?:access denied|forbidden|not authorized|unauthorized)\b", re.I
)
_LOGIN_FORM = re.compile(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", re.I)


class SequenceAnalysisService:
    def analyze(self, request: SequenceAnalysisRequest) -> list[Finding]:
        if request.family == "mfa":
            finding = self._mfa_bypass(request.items)
        else:
            finding = self._vertical_access(request.items)
        return [finding] if finding else []

    def _mfa_bypass(self, items: list[SequenceItem]) -> Finding | None:
        ordered = sorted(
            enumerate(items),
            key=lambda pair: pair[1].step if pair[1].step is not None else 999,
        )
        for first_position, (first_index, first) in enumerate(ordered[:-1]):
            issued = _session_cookies(first.transaction)
            location = _response_header(first.transaction, "location") or ""
            origin = _origin(first.transaction)
            if (
                not origin
                or not issued
                or not 300 <= first.transaction.response.status_code < 400
                or not _MFA_PATH.search(urlsplit(location).path)
            ):
                continue
            for second_position in range(first_position + 1, len(ordered)):
                second_index, second = ordered[second_position]
                target = second.transaction
                if _origin(target) != origin:
                    continue
                # A captured second-factor submission breaks the bypass proof:
                # subsequent access may be an ordinary fully authenticated visit.
                if any(
                    _origin(item.transaction) == origin
                    and item.transaction.request.method.upper() == "POST"
                    and _MFA_PATH.search(urlsplit(item.transaction.request.url).path)
                    for _, item in ordered[first_position + 1 : second_position]
                ):
                    continue
                path = urlsplit(target.request.url).path
                supplied = _request_cookies(target)
                shared_names = sorted(
                    name
                    for name, value in issued.items()
                    if supplied.get(name) == value
                )
                if not shared_names or _MFA_PATH.search(path):
                    continue
                body = target.response.body or ""
                if (
                    not _PROTECTED_PATH.search(path)
                    or not 200 <= target.response.status_code < 300
                    or not _PROTECTED_BODY.search(body)
                    or _DENIED_BODY.search(body)
                    or _LOGIN_FORM.search(body)
                ):
                    continue
                return Finding(
                    weakness=MFA_PRE_SESSION,
                    cwe="CWE-287",
                    severity=Severity.HIGH,
                    confidence=0.9,
                    evidence=[
                        Evidence(
                            location=f"items[{first_index}].response.headers.Set-Cookie",
                            description=(
                                "Password step issued a session cookie and redirected "
                                "to a second-factor endpoint."
                            ),
                        ),
                        Evidence(
                            location=f"items[{second_index}].request.headers.Cookie",
                            description=(
                                "The pre-MFA cookie name and value matched on a "
                                "protected endpoint."
                            ),
                        ),
                        Evidence(
                            location=f"items[{second_index}].response.status_code",
                            description=(
                                f"Protected endpoint returned HTTP "
                                f"{target.response.status_code} with account-page markers."  # noqa: E501
                            ),
                        ),
                    ],
                    explanation=(
                        "A session issued after the password step reached a protected "
                        "account page before the captured sequence completed MFA."
                    ),
                    recommendation=(
                        "Keep the session partially authenticated until the second "
                        "factor succeeds and enforce that state on every protected route."  # noqa: E501
                    ),
                )
        return None

    def _vertical_access(self, items: list[SequenceItem]) -> Finding | None:
        lows = [(index, item) for index, item in enumerate(items) if item.role == "low"]
        highs = [
            (index, item) for index, item in enumerate(items) if item.role == "high"
        ]
        for low_index, low in lows:
            low_tx = low.transaction
            low_path = _endpoint_key(low_tx)
            low_body = low_tx.response.body or ""
            if (
                not _ADMIN_PATH.search(low_path)
                or not 200 <= low_tx.response.status_code < 300
                or _DENIED_BODY.search(low_body)
                or _LOGIN_FORM.search(low_body)
                or not _ADMIN_BODY.search(low_body)
            ):
                continue
            for high_index, high in highs:
                high_tx = high.transaction
                if (
                    not _origin(low_tx)
                    or _origin(high_tx) != _origin(low_tx)
                    or _endpoint_key(high_tx) != low_path
                    or urlsplit(high_tx.request.url).query
                    != urlsplit(low_tx.request.url).query
                    or high_tx.request.body != low_tx.request.body
                    or not _credentials(low_tx)
                    or not _credentials(high_tx)
                    or _credentials(high_tx) == _credentials(low_tx)
                ):
                    continue
                if not 200 <= high_tx.response.status_code < 300:
                    continue
                high_body = high_tx.response.body or ""
                if (
                    _DENIED_BODY.search(high_body)
                    or _LOGIN_FORM.search(high_body)
                    or not _ADMIN_BODY.search(high_body)
                ):
                    continue
                similarity = _body_similarity(low_body, high_body)
                if similarity < 0.75 and not (
                    _ADMIN_BODY.search(low_body) and _ADMIN_BODY.search(high_body)
                ):
                    continue
                return Finding(
                    weakness=VERTICAL_LOW_PRIVILEGE_ACCESS,
                    cwe="CWE-285",
                    severity=Severity.HIGH,
                    confidence=0.9,
                    evidence=[
                        Evidence(
                            location=f"items[{low_index}].response.status_code",
                            description=(
                                f"Low-privileged request to {low_path} returned HTTP "
                                f"{low_tx.response.status_code}."
                            ),
                        ),
                        Evidence(
                            location=f"items[{high_index}].response.status_code",
                            description=(
                                f"High-privileged baseline for the same endpoint returned "  # noqa: E501
                                f"HTTP {high_tx.response.status_code}."
                            ),
                        ),
                        Evidence(
                            location="sequence.response_comparison",
                            description=(
                                f"Low/high response-body similarity was {similarity:.2f}; "  # noqa: E501
                                "no denial marker was observed in the low-role response."  # noqa: E501
                            ),
                        ),
                    ],
                    explanation=(
                        "The low-privileged and high-privileged sessions received matching "  # noqa: E501
                        "successful responses from the same administrative endpoint."
                    ),
                    recommendation=(
                        "Enforce server-side role checks on every administrative action, "  # noqa: E501
                        "deny by default and add regression tests using low-role sessions."  # noqa: E501
                    ),
                )
        return None


def _headers(entries: list[HeaderEntry] | None, values: dict[str, str]):
    if entries is not None:
        return [(item.name.lower(), item.value) for item in entries]
    return [(name.lower(), value) for name, value in values.items()]


def _response_header(transaction: HttpTransaction, name: str) -> str | None:
    return next(
        (
            value
            for key, value in _headers(
                transaction.response.header_entries, transaction.response.headers
            )
            if key == name.lower()
        ),
        None,
    )


def _session_cookies(transaction: HttpTransaction) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in _headers(
        transaction.response.header_entries, transaction.response.headers
    ):
        if key != "set-cookie":
            continue
        pair = value.split(";", 1)[0]
        name, separator, cookie_value = pair.partition("=")
        if (
            separator
            and cookie_value.strip()
            and re.search(r"sess|sid|auth|token|jwt", name, re.I)
        ):
            result[name.strip()] = cookie_value.strip()
    return result


def _request_cookies(transaction: HttpTransaction) -> dict[str, str]:
    value = next(
        (
            item
            for key, item in _headers(
                transaction.request.header_entries, transaction.request.headers
            )
            if key == "cookie"
        ),
        "",
    )
    result = {}
    for part in value.split(";"):
        name, separator, cookie_value = part.strip().partition("=")
        if separator:
            result[name] = cookie_value
    return result


def _endpoint_key(transaction: HttpTransaction) -> str:
    path = urlsplit(transaction.request.url).path.rstrip("/") or "/"
    return f"{transaction.request.method.upper()} {path}"


def _origin(transaction: HttpTransaction) -> tuple[str, str, int] | None:
    try:
        url = urlsplit(transaction.request.url)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return None
        return (
            url.scheme,
            url.hostname,
            url.port or (443 if url.scheme == "https" else 80),
        )
    except ValueError:
        return None


def _credentials(transaction: HttpTransaction) -> tuple[tuple[str, str], ...]:
    authorization = [
        (name, value)
        for name, value in _headers(
            transaction.request.header_entries, transaction.request.headers
        )
        if name == "authorization" and value.strip()
    ]
    if authorization:
        return tuple(sorted(authorization))
    # Analytics, preference and CSRF cookies do not establish a distinct user.
    return tuple(
        sorted(
            (name, value)
            for name, value in _request_cookies(transaction).items()
            if value
            and re.search(r"sess|sid|auth|token|jwt", name, re.I)
            and not re.search(r"csrf|xsrf", name, re.I)
        )
    )


def _body_similarity(left: str, right: str) -> float:
    def normalize(value: str) -> str:
        return " ".join(value.lower().split())[:20_000]

    normalized_left, normalized_right = normalize(left), normalize(right)
    if len(normalized_left) < 20 or len(normalized_right) < 20:
        return 0.0
    return SequenceMatcher(None, normalized_left, normalized_right).ratio()
